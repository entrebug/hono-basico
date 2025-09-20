import { z } from 'zod'

export const createUserSchema = z.object({
    username: z.string().min(5),
    email: z.email(),
    cellphone: z.string().optional(),
}).strict()

export const userIdSchema = z.object({
    userId: z.uuidv4(),
})

export const updateUserSchema = z.object({
    username: z.string().min(5).optional(),
    email: z.email().optional(),
    cellphone: z.string().optional(),
}).strict()

export const adminLoginSchema = z.object({
    key: z.string(),
}).strict()