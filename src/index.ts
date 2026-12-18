import 'dotenv/config'

import Fastify from 'fastify'

import jwt from '@fastify/jwt'
import websocket from '@fastify/websocket'
import cors from '@fastify/cors'

import { createHash, createPublicKey, randomUUID, timingSafeEqual } from 'node:crypto'
import { exportJWK, importPKCS8, importSPKI, type JWK, SignJWT } from 'jose'
import { WebSocket } from 'ws'

interface JwtClaims {
  sub: string
}

interface LoginBody {
  username?: string
  password?: string
}

interface WsQuery {
  token?: string
}

interface ChatMessage {
  id: string
  username: string
  content: string
  timestamp: string
}

declare module '@fastify/jwt' {
  interface FastifyJWT {
    payload: JwtClaims
    user: JwtClaims
  }
}

const config = {
  port: Number(process.env.PORT) || 3000,

  appUrl: process.env.APP_URL?.trim() ? new URL(process.env.APP_URL.trim()).origin : undefined,
  appPassword: process.env.APP_PASSWORD!,

  jwtSecret: process.env.APP_JWT_SECRET!,
  jwtKey: process.env.MEDIAMTX_JWT_KEY!,

  streamPath: process.env.MEDIAMTX_STREAM_PATH!,
}

const privatePem = Buffer.from(config.jwtKey, 'base64').toString('utf8')
const privateKey = await importPKCS8(privatePem, 'RS256')
const publicPem = createPublicKey(privatePem).export({ type: 'spki', format: 'pem' }).toString()
const publicJwk = await exportJWK(await importSPKI(publicPem, 'RS256'))

const jwks: { keys: JWK[] } = {
  keys: [{ ...publicJwk, use: 'sig', alg: 'RS256', kid: 'mediamtx-key-1' }]
}

const messages: ChatMessage[] = []
const clients = new Set<WebSocket>()

const app = Fastify({
  logger: {
    level: 'info',
    redact: ['req.headers.authorization', 'req.url']
  }
})

await app.register(cors, {
  origin: config.appUrl!,
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
})

await app.register(jwt, { secret: config.jwtSecret })
await app.register(websocket, { options: { maxPayload: 16 * 1024 } })

app.post<{ Body: LoginBody }>('/login', async (request, reply) => {
  const username = request.body?.username?.trim()
  const password = request.body?.password

  if (!username || !password) {
    return reply.code(400).send({ error: 'Username and password required' })
  }

  const inputHash = createHash('sha256').update(password).digest()
  const expectedHash = createHash('sha256').update(config.appPassword).digest()

  if (!timingSafeEqual(inputHash, expectedHash)) {
    return reply.code(401).send({ error: 'Invalid password' })
  }

  const token = app.jwt.sign({ sub: username }, { expiresIn: '12h' })

  return {
    token,
    username,
  }
})

app.post(
  '/stream-key',
  {
    preHandler: async (request, reply) => {
      try {
        await request.jwtVerify()
      } catch {
        return reply.code(401).send({ error: 'Unauthorized' })
      }
    }
  },
  async (request, reply) => {
    try {
      const token = await new SignJWT({
        mediamtx_permissions: [{ action: 'read', path: config.streamPath }]
      })
        .setProtectedHeader({ alg: 'RS256', kid: 'mediamtx-key-1', typ: 'JWT' })
        .setSubject(request.user.sub)
        .setIssuer('watch-it-server')
        .setAudience('watch-it-client')
        .setIssuedAt()
        .setExpirationTime('6h')
        .sign(privateKey)

      return { token, tokenType: 'Bearer', expiresIn: 21600 }
    } catch (error) {
      request.log.error(error)
      return reply.code(500).send({ error: 'Failed to generate stream token' })
    }
  }
)

app.get('/.well-known/mediamtx-jwks.json', async () => jwks)

app.get<{ Querystring: WsQuery }>('/ws', { websocket: true }, (socket, request) => {
  if (config.appUrl && request.headers.origin !== config.appUrl) {
    socket.close(1008, 'Invalid origin')
    return
  }

  const token = request.query.token
  if (typeof token !== 'string') {
    socket.close(1008, 'Authentication required')
    return
  }

  let claims: JwtClaims
  try {
    claims = app.jwt.verify<JwtClaims>(token)
  } catch {
    socket.close(1008, 'Invalid or expired token')
    return
  }

  const username = claims.sub
  if (typeof username !== 'string' || !username.trim()) {
    socket.close(1008, 'Invalid user')
    return
  }

  clients.add(socket)

  app.log.info({ username, clients: clients.size }, 'Chat client connected')
  socket.send(JSON.stringify({ type: 'history', messages }))

  socket.on('message', (rawData) => {
    try {
      const data = JSON.parse(rawData.toString())
      if (data?.type !== 'message' || typeof data.content !== 'string') return

      const content = data.content.trim()
      if (!content) return

      const message: ChatMessage = {
        id: randomUUID(),
        username,
        content,
        timestamp: new Date().toISOString()
      }

      messages.push(message)

      const payload = JSON.stringify({ type: 'message', message })
      for (const client of clients) {
        if (client.readyState === WebSocket.OPEN) {
          client.send(payload)
        }
      }
    } catch {}
  })

  socket.on('close', () => {
    clients.delete(socket)
    app.log.info({ username, clients: clients.size }, 'Chat client disconnected')
  })

  socket.on('error', () => {
    clients.delete(socket)
  })
})

await app.listen({ port: config.port, host: '0.0.0.0' })