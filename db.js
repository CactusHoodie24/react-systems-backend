import mysql from "mysql2/promise";

let pool;

export const getPool = () => {
  if (!pool) {
    console.log("DB_HOST:", process.env.DB_HOST); 
    pool = mysql.createPool({
      host: process.env.DB_HOST,
      port: process.env.DB_PORT,
      user: process.env.DB_USER,
      password: process.env.DB_PASSWORD,
      database: process.env.DB_NAME,
      ssl: { rejectUnauthorized: false },
      waitForConnections: true,
      connectionLimit: 10,
    });
  }
  return pool;
};

export const connectDB = async () => {
  try {
    const connection = await getPool().getConnection(); 
    console.log("✅ Connected to MySQL");
    const [rows] = await connection.query("SELECT NOW() as now");
    console.log("🕒 DB Time:", rows[0].now);
    connection.release();
  } catch (err) {
    console.error("❌ DB connection failed:", err.message);
    throw err;
  }
};