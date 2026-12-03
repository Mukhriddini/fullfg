const { Pool, types } = require("pg");

types.setTypeParser(1082, (value) => value);

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});

pool.on("error", (error) => {
  console.error("Ошибка соединения с PostgreSQL:", error.message);
});

module.exports = pool;
