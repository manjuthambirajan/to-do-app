const { z } = require('zod');

const todoSchema = z.object({
  title: z.string().min(1, 'title required').max(100, 'title is too length'),
  done: z.boolean().optional(),
});

module.exports = { todoSchema };