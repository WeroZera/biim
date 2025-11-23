/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import { type Request, type Response, type NextFunction } from 'express'

import logger from '../lib/logger'
import * as security from '../lib/insecurity'

export function serveLogFiles () {
  return (req: Request, res: Response, next: NextFunction) => {
    const file = req.params.file

    logger.warn(`Log file access attempt: ${file} from ${req.ip}`)

    const authHeader = req.headers.authorization
    if (!authHeader) {
      logger.warn(`Unauthorized log access attempt from ${req.ip}`)
      return res.status(401).json({ error: 'Authentication required' })
    }

    try {
      const user = security.authenticatedUsers.from(req)
      if (!user || user.data.role !== 'admin') {
        logger.warn(`Forbidden log access attempt by user ${user?.data?.email || 'unknown'} from ${req.ip}`)
        return res.status(403).json({ error: 'Admin access required' })
      }
    } catch (err) {
      logger.warn(`Invalid auth for log access from ${req.ip}`)
      return res.status(401).json({ error: 'Invalid authentication' })
    }

    if (!file.includes('/')) {
      res.sendFile(path.resolve('logs/', file))
    } else {
      res.status(403)
      next(new Error('File names cannot contain forward slashes!'))
    }
  }
}
