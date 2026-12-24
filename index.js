require('dotenv').config();

const crypto = require('crypto');
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const Todo = require('./todo');
const User = require('./users');
const auth = require('./auth');
const { todoSchema } = require('./schema');

const app = express();
app.use(express.json());
app.use(express.static('public'));

mongoose
  .connect(process.env.MONGO_URL)
  .then(() => console.log('Database connected'))
  .catch((err) => console.log('Database error:', err.message));

app.post('/signup', async (req, res) => {
  const username = String(req.body.username || '').trim().toLowerCase();
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  if (!username || !email || !password) {
    return res.status(400).json({ error: 'Username, email and password are required' });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters' });
  }
  if (await User.findOne({ email })) {
    return res.status(409).json({ error: 'This email is already registered' });
  }
  if (await User.findOne({ username })) {
    return res.status(409).json({ error: 'This username is already taken' });
  }

  const hash = await bcrypt.hash(password, 10);
  const user = await User.create({ username, email, password: hash });

  res.status(201).json({ id: user._id, username: user.username, email: user.email });
});

app.post('/login', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const password = String(req.body.password || '');

  const user = await User.findOne({ email });
  if (!user) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  const ok = await bcrypt.compare(password, user.password);
  if (!ok) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  const token = jwt.sign({ id: user._id }, process.env.SECRET, { expiresIn: '1d' });
  res.json({ token });
});

app.get('/me', auth, async (req, res) => {
  const user = await User.findById(req.userId);
  if (!user) {
    return res.status(401).json({ error: 'Please log in' });
  }
  res.json({ username: user.username, email: user.email });
});

app.post('/forgot-password', async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase();
  const user = await User.findOne({ email });

  if (user) {
    const token = crypto.randomBytes(32).toString('hex');
    user.resetTokenHash = crypto.createHash('sha256').update(token).digest('hex');
    user.resetTokenExpires = new Date(Date.now() + 15 * 60 * 1000);
    await user.save();

    const port = process.env.PORT || 3000;
    console.log('Password reset link: http://localhost:' + port + '/#/reset/' + token);
  }

  res.json({ message: 'If this email is registered, a reset link has been sent.' });
});

app.post('/reset-password', async (req, res) => {
  const token = String(req.body.token || '');
  const password = String(req.body.password || '');

  if (!token || !password) {
    return res.status(400).json({ error: 'Token and new password are required' });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters' });
  }

  const hash = crypto.createHash('sha256').update(token).digest('hex');
  const user = await User.findOne({
    resetTokenHash: hash,
    resetTokenExpires: { $gt: new Date() },
  });

  if (!user) {
    return res.status(400).json({ error: 'This reset link is invalid or has expired' });
  }

  user.password = await bcrypt.hash(password, 10);
  user.resetTokenHash = undefined;
  user.resetTokenExpires = undefined;
  await user.save();

  res.json({ message: 'Password updated. Please log in.' });
});

app.get('/todos', auth, async (req, res) => {
  const todos = await Todo.find({ user: req.userId });
  res.json(todos);
});

app.post('/todos', auth, async (req, res) => {
  const result = todoSchema.safeParse(req.body);

  if (!result.success) {
    return res.status(400).json({ error: result.error.issues[0].message });
  }

  const todo = await Todo.create({ ...result.data, user: req.userId });
  res.status(201).json(todo);
});

app.put('/todos/:id', auth, async (req, res) => {
  const result = todoSchema.partial().safeParse(req.body);

  if (!result.success) {
    return res.status(400).json({ error: result.error.issues[0].message });
  }

  const todo = await Todo.findOneAndUpdate(
    { _id: req.params.id, user: req.userId },
    result.data,
    { new: true }
  );

  if (!todo) {
    return res.status(404).json({ error: 'Todo not found' });
  }
  res.json(todo);
});

app.delete('/todos/:id', auth, async (req, res) => {
  const todo = await Todo.findOneAndDelete({ _id: req.params.id, user: req.userId });

  if (!todo) {
    return res.status(404).json({ error: 'Todo not found' });
  }
  res.status(204).send();
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log('Server running on port ' + PORT);
});