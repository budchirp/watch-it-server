import 'dotenv/config'

import { importPKCS8, SignJWT } from 'jose'

const privatePem = Buffer.from(process.env.MEDIAMTX_JWT_KEY, 'base64').toString('utf8')
const privateKey = await importPKCS8(privatePem, 'RS256')

const token = await new SignJWT({
  mediamtx_permissions: [{ action: 'publish', path: 'live' }]
})
  .setProtectedHeader({ alg: 'RS256', kid: 'mediamtx-key-1', typ: 'JWT' })
  .setSubject('obs')
  .setIssuer('my-private-app')
  .setAudience('mediamtx')
  .setIssuedAt()
  .setExpirationTime('365d')
  .sign(privateKey)

console.log(token)