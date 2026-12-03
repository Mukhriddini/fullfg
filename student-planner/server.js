require("dotenv").config();

const express = require("express");
const cors = require("cors");
const pool = require("./db");
const {
  hashPassword,
  verifyPassword,
  createToken,
  requireAuth,
} = require("./auth");

if (!process.env.DATABASE_URL) {
  throw new Error("Укажите DATABASE_URL в файле .env.");
}
if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET в .env должен содержать не менее 32 символов.");
}

const app = express();
const port = Number(process.env.PORT) || 3000;

app.use(cors());
app.use(express.json({ limit: "10kb" }));

function asyncHandler(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

function parseDate(value) {
  if (value === undefined || value === null || value === "") return null;
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(value)) {
    return undefined;
  }
  const date = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value
    ? value
    : undefined;
}

function validEmail(value) {
  return typeof value === "string" &&
    value.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}

app.get("/api/health", (req, res) => {
  res.json({ status: "ok" });
});

app.post("/api/auth/register", asyncHandler(async (req, res) => {
  const name = typeof req.body.name === "string" ? req.body.name.trim() : "";
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";

  if (name.length < 1 || name.length > 50) {
    return res.status(400).json({ error: "Имя должно содержать от 1 до 50 символов." });
  }
  if (!validEmail(email)) {
    return res.status(400).json({ error: "Введите корректный адрес электронной почты." });
  }
  if (password.length < 8 || password.length > 128) {
    return res.status(400).json({ error: "Пароль должен содержать от 8 до 128 символов." });
  }

  const passwordHash = await hashPassword(password);
  const result = await pool.query(
    "INSERT INTO users (name, email, password_hash) VALUES ($1, $2, $3) RETURNING id, name, email",
    [name, email, passwordHash]
  );
  const user = result.rows[0];

  return res.status(201).json({ user, token: createToken(user.id) });
}));

app.post("/api/auth/login", asyncHandler(async (req, res) => {
  const email = typeof req.body.email === "string" ? req.body.email.trim().toLowerCase() : "";
  const password = typeof req.body.password === "string" ? req.body.password : "";

  if (!validEmail(email) || password.length === 0) {
    return res.status(400).json({ error: "Укажите корректную почту и пароль." });
  }

  const result = await pool.query(
    "SELECT id, name, email, password_hash FROM users WHERE email = $1",
    [email]
  );
  const user = result.rows[0];

  if (!user || !(await verifyPassword(password, user.password_hash))) {
    return res.status(401).json({ error: "Неверная почта или пароль." });
  }

  return res.json({
    user: { id: user.id, name: user.name, email: user.email },
    token: createToken(user.id),
  });
}));

app.get("/api/tasks", requireAuth, asyncHandler(async (req, res) => {
  const result = await pool.query(
    `SELECT id, title, description, due_date, completed, created_at
     FROM tasks
     WHERE user_id = $1
     ORDER BY completed ASC, due_date ASC NULLS LAST, created_at DESC`,
    [req.userId]
  );
  return res.json({ tasks: result.rows });
}));

app.post("/api/tasks", requireAuth, asyncHandler(async (req, res) => {
  const title = typeof req.body.title === "string" ? req.body.title.trim() : "";
  const description = typeof req.body.description === "string"
    ? req.body.description.trim()
    : "";
  const dueDate = parseDate(req.body.dueDate);

  if (title.length < 1 || title.length > 160) {
    return res.status(400).json({ error: "Название должно содержать от 1 до 160 символов." });
  }
  if (description.length > 1000) {
    return res.status(400).json({ error: "Описание не должно превышать 1000 символов." });
  }
  if (dueDate === undefined) {
    return res.status(400).json({ error: "Проверьте дату выполнения." });
  }

  const result = await pool.query(
    `INSERT INTO tasks (user_id, title, description, due_date)
     VALUES ($1, $2, $3, $4)
     RETURNING id, title, description, due_date, completed, created_at`,
    [req.userId, title, description, dueDate]
  );
  return res.status(201).json({ task: result.rows[0] });
}));

app.patch("/api/tasks/:id", requireAuth, asyncHandler(async (req, res) => {
  const taskId = req.params.id;
  if (!/^\d+$/.test(taskId)) {
    return res.status(400).json({ error: "Некорректный номер задачи." });
  }
  if (typeof req.body.completed !== "boolean") {
    return res.status(400).json({ error: "Поле completed должно быть true или false." });
  }

  const result = await pool.query(
    `UPDATE tasks SET completed = $1
     WHERE id = $2 AND user_id = $3
     RETURNING id, title, description, due_date, completed, created_at`,
    [req.body.completed, taskId, req.userId]
  );
  if (result.rowCount === 0) {
    return res.status(404).json({ error: "Задача не найдена." });
  }
  return res.json({ task: result.rows[0] });
}));

app.delete("/api/tasks/:id", requireAuth, asyncHandler(async (req, res) => {
  const taskId = req.params.id;
  if (!/^\d+$/.test(taskId)) {
    return res.status(400).json({ error: "Некорректный номер задачи." });
  }

  const result = await pool.query(
    "DELETE FROM tasks WHERE id = $1 AND user_id = $2",
    [taskId, req.userId]
  );
  if (result.rowCount === 0) {
    return res.status(404).json({ error: "Задача не найдена." });
  }
  return res.status(204).end();
}));

app.use((req, res) => {
  res.status(404).json({ error: "Маршрут не найден." });
});

app.use((error, req, res, next) => {
  if (error.type === "entity.parse.failed") {
    return res.status(400).json({ error: "Тело запроса должно содержать корректный JSON." });
  }
  if (error.code === "23505") {
    return res.status(409).json({ error: "Аккаунт с такой почтой уже существует." });
  }
  console.error(error);
  return res.status(500).json({ error: "Внутренняя ошибка сервера." });
});

app.listen(port, "0.0.0.0", () => {
  console.log(`Сервер запущен: http://localhost:${port}`);
});
