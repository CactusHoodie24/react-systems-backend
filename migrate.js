import 'dotenv/config';
import mysql from "mysql2/promise";

const migrate = async () => {
  // ✅ Connection created here, inside async function — env is ready by now
  const pool = mysql.createPool({
    host: process.env.DB_HOST,
    port: process.env.DB_PORT,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    ssl: { rejectUnauthorized: false },
    waitForConnections: true,
    connectionLimit: 10,
  });

  console.log("DB_HOST:", process.env.DB_HOST); 

  try {
    console.log("🔄 Running migrations...");

    // ─── 1. COMPANIES ───────────────────────────────────────────────────────────
    // Created first — users & items both FK reference it
    await pool.query(`
      CREATE TABLE IF NOT EXISTS companies (
        id            INT AUTO_INCREMENT PRIMARY KEY,
        name          VARCHAR(255) NOT NULL,
        email         VARCHAR(255) UNIQUE NOT NULL,  -- unique index auto-created
        phone         VARCHAR(50),
        address       TEXT,
        industry      VARCHAR(100),
        created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

        -- Search companies by name or industry
        INDEX idx_companies_name      (name),
        INDEX idx_companies_industry  (industry),
        INDEX idx_companies_created_at (created_at)
      )
    `);
    console.log("✅ companies table ready");

    // ─── 2. USERS ───────────────────────────────────────────────────────────────
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id            INT AUTO_INCREMENT PRIMARY KEY,
        name          VARCHAR(255) NOT NULL,
        email         VARCHAR(255) UNIQUE NOT NULL,  -- unique index auto-created
        password      VARCHAR(255) NOT NULL,
        company_id    INT,
        created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

        CONSTRAINT fk_user_company
          FOREIGN KEY (company_id) REFERENCES companies(id)
          ON DELETE SET NULL
          ON UPDATE CASCADE,

        -- Lookup users by company, name, or join date
        INDEX idx_users_company_id  (company_id),
        INDEX idx_users_name        (name),
        INDEX idx_users_created_at  (created_at),

        -- Composite: fetch all users in a company sorted by name
        INDEX idx_users_company_name (company_id, name)
      )
    `);
    console.log("✅ users table ready");

    // ─── 3. ITEMS ───────────────────────────────────────────────────────────────
    await pool.query(`
      CREATE TABLE IF NOT EXISTS items (
        id            INT AUTO_INCREMENT PRIMARY KEY,
        item_name     VARCHAR(255) NOT NULL,
        quantity      INT NOT NULL DEFAULT 0,
        company_id    INT,
        created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

        CONSTRAINT fk_item_company
          FOREIGN KEY (company_id) REFERENCES companies(id)
          ON DELETE SET NULL
          ON UPDATE CASCADE,

        -- Lookup items by company, name, or low stock queries
        INDEX idx_items_company_id        (company_id),
        INDEX idx_items_item_name         (item_name),
        INDEX idx_items_quantity          (quantity),

        -- Composite: fetch all items in a company sorted by name
        INDEX idx_items_company_name      (company_id, item_name),

        -- Composite: low stock alerts per company (WHERE company_id = ? AND quantity < ?)
        INDEX idx_items_company_quantity  (company_id, quantity)
      )
    `);
    console.log("✅ items table ready");

    console.log("\n🚀 All migrations completed successfully!");
    process.exit(0);
  } catch (err) {
    console.error("❌ Migration failed:", err.message);
    process.exit(1);
  }
};

migrate();
