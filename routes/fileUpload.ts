/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import os from 'node:os'
import fs from 'node:fs'
import vm from 'node:vm'
import path from 'node:path'
import yaml from 'js-yaml'
import libxml from 'libxmljs2'
import unzipper from 'unzipper'
import { type NextFunction, type Request, type Response } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as utils from '../lib/utils'

function ensureFileIsPassed ({ file }: Request, res: Response, next: NextFunction) {
  if (file != null) {
    next()
  } else {
    return res.status(400).json({ error: 'File is not passed' })
  }
}

function handleZipFileUpload ({ file }: Request, res: Response, next: NextFunction) {
  if (utils.endsWith(file?.originalname.toLowerCase(), '.zip')) {
    if (((file?.buffer) != null) && utils.isChallengeEnabled(challenges.fileWriteChallenge)) {
      const buffer = file.buffer
      const filename = file.originalname.toLowerCase()
      const tempFile = path.join(os.tmpdir(), filename)
      fs.open(tempFile, 'w', function (err, fd) {
        if (err != null) { next(err) }
        fs.write(fd, buffer, 0, buffer.length, null, function (err) {
          if (err != null) { next(err) }
          fs.close(fd, function () {
            fs.createReadStream(tempFile)
              .pipe(unzipper.Parse())
              .on('entry', function (entry: any) {
                const fileName = entry.path
                const absolutePath = path.resolve('private/uploads/complaints/' + fileName)
                challengeUtils.solveIf(challenges.fileWriteChallenge, () => { return absolutePath === path.resolve('ftp/legal.md') })
                if (absolutePath.includes(path.resolve('private/uploads/complaints/'))) {
                  entry.pipe(fs.createWriteStream('private/uploads/complaints/' + fileName).on('error', function (err) { next(err) }))
                } else {
                  entry.autodrain()
                }
              }).on('error', function (err: unknown) { next(err) })
          })
        })
      })
    }
    res.status(204).end()
  } else {
    next()
  }
}

function checkUploadSize ({ file }: Request, res: Response, next: NextFunction) {
  if (file != null) {
    challengeUtils.solveIf(challenges.uploadSizeChallenge, () => { return file?.size > 100000 })
  }
  next()
}

function checkFileType ({ file }: Request, res: Response, next: NextFunction) {
  if (!file?.originalname) return next()

  const decodedName = decodeURIComponent(file.originalname)

  const extMatch = decodedName.match(/\.([a-zA-Z0-9]+)$/)
  if (!extMatch) {
    return res.status(400).json({ error: 'File must have a valid extension' })
  }

  const fileType = extMatch[1].toLowerCase()

  const allowedExtensions = ['pdf', 'xml', 'zip', 'yml', 'yaml']

  if (!allowedExtensions.includes(fileType)) {
    return res.status(400).json({ error: 'File type not allowed' })
  }

  challengeUtils.solveIf(challenges.uploadTypeChallenge, () => {
    return !allowedExtensions.includes(fileType)
  })

  next()
}

function checkFileSignature ({ file }: Request, res: Response, next: NextFunction) {
  if (!file?.buffer) return next()

  const buffer = file.buffer
  const fileType = file.originalname.substr(file.originalname.lastIndexOf('.') + 1).toLowerCase()

  let isValid = false
  if (fileType === 'pdf' && buffer.length >= 4 && buffer.slice(0, 4).toString() === '%PDF') {
    isValid = true
  } else if (fileType === 'zip' && buffer.length >= 4 && buffer.slice(0, 4).toString() === 'PK\x03\x04') {
    isValid = true
  } else if (fileType === 'xml' && buffer.length > 0) {
    const str = buffer.toString('utf8', 0, 100)
    if (str.startsWith('<?xml') || str.startsWith('<')) {
      isValid = true
    }
  } else if ((fileType === 'yml' || fileType === 'yaml') && buffer.length > 0) {
    const str = buffer.toString('utf8', 0, 100)
    if (str.includes('---') || str.startsWith('{') || str.startsWith('[')) {
      isValid = true
    }
  }

  if (!isValid) {
    return res.status(400).json({ error: 'File signature does not match the declared file type' })
  }

  next()
}

function checkContentType ({ file }: Request, res: Response, next: NextFunction) {
  if (!file?.mimetype) return next()

  const fileType = file.originalname.substr(file.originalname.lastIndexOf('.') + 1).toLowerCase()
  const mimeType = file.mimetype.toLowerCase()

  const expectedMimes: { [key: string]: string[] } = {
    pdf: ['application/pdf'],
    xml: ['application/xml', 'text/xml'],
    zip: ['application/zip'],
    yml: ['application/x-yaml', 'text/yaml', 'text/plain'],
    yaml: ['application/x-yaml', 'text/yaml', 'text/plain']
  }

  const allowedMimes = expectedMimes[fileType]
  if (allowedMimes && !allowedMimes.includes(mimeType)) {
    console.warn(`Content-Type ${mimeType} does not match expected for ${fileType}`)
  }

  next()
}

function handleXmlUpload ({ file }: Request, res: Response, next: NextFunction) {
  if (utils.endsWith(file?.originalname.toLowerCase(), '.xml')) {
    challengeUtils.solveIf(challenges.deprecatedInterfaceChallenge, () => { return true })
    if (((file?.buffer) != null) && utils.isChallengeEnabled(challenges.deprecatedInterfaceChallenge)) { // XXE attacks in Docker/Heroku containers regularly cause "segfault" crashes
      const data = file.buffer.toString()
      try {
        const sandbox = { libxml, data }
        vm.createContext(sandbox)
        const xmlDoc = vm.runInContext('libxml.parseXml(data, { noblanks: true, noent: false, nocdata: true, nonet: true })', sandbox, { timeout: 2000 })
        const xmlString = xmlDoc.toString(false)
        challengeUtils.solveIf(challenges.xxeFileDisclosureChallenge, () => { return (utils.matchesEtcPasswdFile(xmlString) || utils.matchesSystemIniFile(xmlString)) })
        res.status(410)
        next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + utils.trunc(xmlString, 400) + ' (' + file.originalname + ')'))
      } catch (err: any) { // TODO: Remove any
        if (utils.contains(err.message, 'Script execution timed out')) {
          if (challengeUtils.notSolved(challenges.xxeDosChallenge)) {
            challengeUtils.solve(challenges.xxeDosChallenge)
          }
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          res.status(410)
          next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + err.message + ' (' + file.originalname + ')'))
        }
      }
    } else {
      res.status(410)
      next(new Error('B2B customer complaints via file upload have been deprecated for security reasons (' + file?.originalname + ')'))
    }
  }
  next()
}

function handleYamlUpload ({ file }: Request, res: Response, next: NextFunction) {
  if (utils.endsWith(file?.originalname.toLowerCase(), '.yml') || utils.endsWith(file?.originalname.toLowerCase(), '.yaml')) {
    challengeUtils.solveIf(challenges.deprecatedInterfaceChallenge, () => { return true })
    if (((file?.buffer) != null) && utils.isChallengeEnabled(challenges.deprecatedInterfaceChallenge)) {
      const data = file.buffer.toString()
      try {
        const sandbox = { yaml, data }
        vm.createContext(sandbox)
        const yamlString = vm.runInContext('JSON.stringify(yaml.load(data))', sandbox, { timeout: 2000 })
        res.status(410)
        next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + utils.trunc(yamlString, 400) + ' (' + file.originalname + ')'))
      } catch (err: any) { // TODO: Remove any
        if (utils.contains(err.message, 'Invalid string length') || utils.contains(err.message, 'Script execution timed out')) {
          if (challengeUtils.notSolved(challenges.yamlBombChallenge)) {
            challengeUtils.solve(challenges.yamlBombChallenge)
          }
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          res.status(410)
          next(new Error('B2B customer complaints via file upload have been deprecated for security reasons: ' + err.message + ' (' + file.originalname + ')'))
        }
      }
    } else {
      res.status(410)
      next(new Error('B2B customer complaints via file upload have been deprecated for security reasons (' + file?.originalname + ')'))
    }
  }
  res.status(204).end()
}

export {
  ensureFileIsPassed,
  handleZipFileUpload,
  checkUploadSize,
  checkFileType,
  checkFileSignature,
  checkContentType,
  handleXmlUpload,
  handleYamlUpload
}
