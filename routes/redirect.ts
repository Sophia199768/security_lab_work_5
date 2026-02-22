/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'

export function performRedirect () {
  return ({ query }: Request, res: Response, next: NextFunction) => {
    const toUrl = query.to as string

    if (!toUrl) {
      return res.status(400).json({ error: 'Missing redirect target' })
    }

    try {
      const parsedUrl = new URL(toUrl)

      const isAllowed = [...security.redirectAllowlist].some(allowed => {
        const allowedUrl = new URL(allowed)
        return (
          parsedUrl.origin === allowedUrl.origin &&
                    parsedUrl.pathname === allowedUrl.pathname
        )
      })

      if (!isAllowed) {
        return res.status(406).json({
          error: 'Unrecognized target URL'
        })
      }

      challengeUtils.solveIf(
        challenges.redirectCryptoCurrencyChallenge,
        () =>
          toUrl === 'https://explorer.dash.org/address/Xr556RzuwX6hg5EGpkybbv5RanJoZN17kW' ||
                    toUrl === 'https://blockchain.info/address/1AbKfgvw9psQ41NbLi8kufDQTezwG8DRZm' ||
                    toUrl === 'https://etherscan.io/address/0x0f933ab9fcaaa782d0279c300d73750e1311eae6'
      )

      challengeUtils.solveIf(
        challenges.redirectChallenge,
        () => false
      )

      res.redirect(parsedUrl.toString())
    } catch {
      return res.status(400).json({
        error: 'Invalid URL format'
      })
    }
  }
}
