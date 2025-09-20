import { serve } from '@hono/node-server'
import { randomUUID } from 'crypto';
import { Hono } from 'hono'
import { zValidator } from '@hono/zod-validator';
import { adminLoginSchema, createUserSchema, updateUserSchema, userIdSchema } from './schemas.js';
import 'dotenv/config'
import { sign, verify } from 'hono/jwt'
import { createMiddleware } from 'hono/factory'

const SECRET_KEY = process.env.SECRET_KEY || ''
const SECRET_JWT = process.env.SECRET_JWT || ''

const app = new Hono()

interface User {
  id: string
  username: string;
  email: string;
  cellphone?: string;
}

enum Roles {
  ADMIN = 'admin',
  USER = 'user'
}

let users: User[] = [];

const authJWT = (role: Roles) => createMiddleware(async (c, next) => {
  try {
    const authorization = c.req.header("Authorization")
  
    if (!authorization) {
      return c.json({ message: 'No autorizado' }, 401)
    }

    const [key, token] = authorization.split(' ')

    if (key !== 'Bearer') {
      return c.json({ message: 'No autorizado' }, 401)
    }

    const payload = await verify(token, SECRET_JWT)

    if (payload['role'] !== role) {
      return c.json({ message: 'No autorizado' }, 401)
    }
    
    await next()
  } catch {
    return c.json({ message: 'No autorizado' }, 401)
  }
})

// app.use(
//   '/auth/*',
//   jwt({
//     secret: SECRET_JWT,
//   })
// )

app.post('/user',
  authJWT(Roles.USER), 
  zValidator('json', createUserSchema),
  async (c) => {
  const createUser = c.req.valid('json')

  const user = {
    id: randomUUID(),
    ...createUser,
  }

  users.push(user)

  return c.json(user, 201)
})

app.get('/user', async (c) => {
  return c.json(users)
})

app.patch('/user/:userId', 
  zValidator('param', userIdSchema),
  zValidator('json', updateUserSchema),
  async (c) => {
  const { userId } = c.req.valid('param')
  const updateUser = c.req.valid('json')

  const userPosition = users.findIndex((u) => u.id === userId);

  const newUser = {
    ...users[userPosition],
    ...updateUser
  }

  users[userPosition] = newUser;

  return c.json(newUser)
})

app.delete('/user/:userId', 
  zValidator('param', userIdSchema),
  async (c) => {
  const { userId } = c.req.valid('param')

  users = users.filter((u) => u.id !== userId)

  return c.json({ message: 'deleted' })
})

app.post('/admin/login', 
  zValidator('json', adminLoginSchema),
  async (c) => {
  
  const { key } = c.req.valid('json')

  if (key !== SECRET_KEY) {
    return c.json({ message: 'No autorizado' }, 401)
  }

  const token = await sign({ role: Roles.ADMIN }, SECRET_JWT)

  return c.json({ token })
})

serve({
  fetch: app.fetch,
  port: 3000
}, (info) => {
  console.log(`Server is running on http://localhost:${info.port}`)
})
