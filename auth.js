const jwt = require('jsonwebtoken');

module.exports = function auth(req, res, next) {
  const header = req.headers.authorization;
  if (!header) {
    return res.status(401).json({ error: 'Please log in' });
  }

  const token = header.split(' ')[1];

  try {
    const data = jwt.verify(token, process.env.SECRET);
    req.userId = data.id;
    next();
  } catch {
    res.status(401).json({ error: 'Invalid token' });
  }
};