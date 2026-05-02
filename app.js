import express from "express";
import crypto from "node:crypto";
import { promisify } from "node:util";
import { getPool } from "./db.js";

const app = express();
const scryptAsync = promisify(crypto.scrypt);
const isProduction = process.env.NODE_ENV === "production";

const parseOrigins = (value = "") =>
  value
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);

const allowedOrigins = [
  ...parseOrigins(process.env.CORS_ORIGINS),
  ...parseOrigins(process.env.CLIENT_URL),
  ...parseOrigins(process.env.FRONTEND_URL),
  ...(isProduction
    ? []
    : ["http://localhost:3000", "http://localhost:5173", "http://localhost:5174"]),
];

// Middleware
app.use(express.json());
app.use((req, res, next) => {
  const origin = req.headers.origin;

  if (!origin || allowedOrigins.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin || "*");
  }

  res.setHeader("Vary", "Origin");
  res.setHeader(
    "Access-Control-Allow-Methods",
    "GET, POST, PUT, PATCH, DELETE, OPTIONS"
  );
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

  if (req.method === "OPTIONS") {
    return origin && !allowedOrigins.includes(origin)
      ? res.sendStatus(403)
      : res.sendStatus(204);
  }

  return next();
});

const JWT_SECRET = process.env.JWT_SECRET || "change-this-dev-secret";

const sanitizeBody = (body) => {
  if (!body || typeof body !== "object") {
    return body;
  }

  const sanitized = { ...body };

  if ("password" in sanitized) {
    sanitized.password = "[redacted]";
  }

  return sanitized;
};

const logResponse = (label, req, res) => {
  const startedAt = Date.now();

  res.on("finish", () => {
    console.log(label, {
      method: req.method,
      path: req.originalUrl,
      statusCode: res.statusCode,
      durationMs: Date.now() - startedAt,
    });
  });
};

const base64Url = (input) =>
  Buffer.from(input)
    .toString("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");

const decodeBase64Url = (input) => {
  const base64 = input.replace(/-/g, "+").replace(/_/g, "/");
  return Buffer.from(base64, "base64").toString("utf8");
};

const createToken = (payload) => {
  const header = { alg: "HS256", typ: "JWT" };
  const now = Math.floor(Date.now() / 1000);
  const body = {
    ...payload,
    iat: now,
    exp: now + 60 * 60 * 24,
  };

  const unsignedToken = `${base64Url(JSON.stringify(header))}.${base64Url(
    JSON.stringify(body)
  )}`;
  const signature = crypto
    .createHmac("sha256", JWT_SECRET)
    .update(unsignedToken)
    .digest("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");

  return `${unsignedToken}.${signature}`;
};

const verifyToken = (token) => {
  const parts = token.split(".");

  if (parts.length !== 3) {
    return null;
  }

  const [encodedHeader, encodedPayload, signature] = parts;
  const unsignedToken = `${encodedHeader}.${encodedPayload}`;
  const expectedSignature = crypto
    .createHmac("sha256", JWT_SECRET)
    .update(unsignedToken)
    .digest("base64")
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");

  const signatureBuffer = Buffer.from(signature);
  const expectedSignatureBuffer = Buffer.from(expectedSignature);

  if (
    signatureBuffer.length !== expectedSignatureBuffer.length ||
    !crypto.timingSafeEqual(signatureBuffer, expectedSignatureBuffer)
  ) {
    return null;
  }

  try {
    const header = JSON.parse(decodeBase64Url(encodedHeader));
    const payload = JSON.parse(decodeBase64Url(encodedPayload));
    const now = Math.floor(Date.now() / 1000);

    if (header.alg !== "HS256" || header.typ !== "JWT") {
      return null;
    }

    if (!payload.user_id || !payload.user_company_id || payload.exp < now) {
      return null;
    }

    return payload;
  } catch {
    return null;
  }
};

const hashPassword = async (password) => {
  const salt = crypto.randomBytes(16).toString("hex");
  const derivedKey = await scryptAsync(password, salt, 64);
  return `${salt}:${derivedKey.toString("hex")}`;
};

const verifyPassword = async (password, storedPassword) => {
  const [salt, storedKey] = storedPassword.split(":");

  if (!salt || !storedKey) {
    return false;
  }

  const derivedKey = await scryptAsync(password, salt, 64);
  const storedBuffer = Buffer.from(storedKey, "hex");

  return (
    storedBuffer.length === derivedKey.length &&
    crypto.timingSafeEqual(storedBuffer, derivedKey)
  );
};

const formatUserResponse = (row) => ({
  user: {
    id: row.user_id,
    name: row.user_name,
    email: row.user_email,
    company_name: row.company_name,
    company_id: row.user_company_id,
    created_at: row.user_created_at,
    updated_at: row.user_updated_at,
  },
  company: row.company_id
    ? {
        id: row.company_id,
        name: row.company_name,
        email: row.company_email,
        phone: row.company_phone,
        address: row.company_address,
        industry: row.company_industry,
        created_at: row.company_created_at,
        updated_at: row.company_updated_at,
      }
    : null,
});

const getUserWithCompany = async (userId) => {
  const [rows] = await getPool().query(
    `
      SELECT
        u.id AS user_id,
        u.name AS user_name,
        u.email AS user_email,
        u.company_id AS user_company_id,
        u.created_at AS user_created_at,
        u.updated_at AS user_updated_at,
        c.id AS company_id,
        c.name AS company_name,
        c.email AS company_email,
        c.phone AS company_phone,
        c.address AS company_address,
        c.industry AS company_industry,
        c.created_at AS company_created_at,
        c.updated_at AS company_updated_at
      FROM users u
      LEFT JOIN companies c ON c.id = u.company_id
      WHERE u.id = ?
      LIMIT 1
    `,
    [userId]
  );

  return rows[0];
};

const authenticateToken = async (req, res, next) => {
  logResponse("Auth middleware response:", req, res);

  const authorization = req.headers.authorization;
  const [scheme, token] = authorization?.split(" ") ?? [];

  console.log("Auth middleware:", {
    method: req.method,
    path: req.originalUrl,
    hasAuthorizationHeader: Boolean(authorization),
    scheme,
    hasToken: Boolean(token),
  });

  if (scheme !== "Bearer" || !token) {
    return res.status(401).json({ message: "Missing or invalid token" });
  }

  const payload = verifyToken(token);

  console.log("Auth token payload:", payload
    ? {
        user_id: payload.user_id,
        user_company_id: payload.user_company_id,
        exp: payload.exp,
      }
    : null);

  if (!payload) {
    return res.status(401).json({ message: "Missing or invalid token" });
  }

  if (!payload.user_id || !payload.user_company_id) {
    return res.status(401).json({
      message: "Token must include user_id and user_company_id",
    });
  }

  try {
    console.log("Auth DB lookup:", {
      user_id: payload.user_id,
      user_company_id: payload.user_company_id,
    });

    const [rows] = await getPool().query(
      `
        SELECT id, name, email, company_id
        FROM users
        WHERE id = ? AND company_id = ?
        LIMIT 1
      `,
      [payload.user_id, payload.user_company_id]
    );

    if (!rows.length) {
      return res.status(401).json({ message: "User no longer exists" });
    }

    console.log("Auth user matched:", {
      user_id: rows[0].id,
      user_company_id: rows[0].company_id,
    });

    req.user = {
      id: rows[0].id,
      name: rows[0].name,
      email: rows[0].email,
      company_id: rows[0].company_id,
    };

    return next();
  } catch (err) {
    return next(err);
  }
};

// Routes
app.get("/", (req, res) => {
  res.json({ message: "API running" });
});

app.get("/api/time", async (req, res) => {
  try {
    const [rows] = await getPool().query("SELECT NOW() AS now");
    res.json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/register", async (req, res, next) => {
  const { name, email, password } = req.body;

  if (!name || !email || !password) {
    return res
      .status(400)
      .json({ message: "name, email, and password are required" });
  }

  const connection = await getPool().getConnection();

  try {
    await connection.beginTransaction();

    const companyEmail = `company-${crypto.randomUUID()}@example.local`;
    const [companyResult] = await connection.query(
      `
        INSERT INTO companies (name, email, phone, address, industry)
        VALUES (?, ?, ?, ?, ?)
      `,
      [
        `${name}'s Company`,
        companyEmail,
        "000-000-0000",
        "Not provided",
        "General",
      ]
    );

    const hashedPassword = await hashPassword(password);
    const [userResult] = await connection.query(
      `
        INSERT INTO users (name, email, password, company_id)
        VALUES (?, ?, ?, ?)
      `,
      [name, email, hashedPassword, companyResult.insertId]
    );

    await connection.commit();

    const userRow = await getUserWithCompany(userResult.insertId);
    const token = createToken({
      user_id: userRow.user_id,
      user_company_id: userRow.user_company_id,
    });

    return res.status(201).json({
      message: "User registered",
      token,
      ...formatUserResponse(userRow),
    });
  } catch (err) {
    await connection.rollback();

    if (err.code === "ER_DUP_ENTRY") {
      return res.status(409).json({ message: "Email already exists" });
    }

    return next(err);
  } finally {
    connection.release();
  }
});

app.post("/api/login", async (req, res, next) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return res
      .status(400)
      .json({ message: "email and password are required" });
  }

  try {
    const [users] = await getPool().query(
      "SELECT id, password FROM users WHERE email = ? LIMIT 1",
      [email]
    );

    if (!users.length) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const passwordMatches = await verifyPassword(password, users[0].password);

    if (!passwordMatches) {
      return res.status(401).json({ message: "Invalid email or password" });
    }

    const userRow = await getUserWithCompany(users[0].id);
    const token = createToken({
      user_id: userRow.user_id,
      user_company_id: userRow.user_company_id,
    });

    return res.json({
      message: "Login successful",
      token,
      ...formatUserResponse(userRow),
    });
  } catch (err) {
    return next(err);
  }
});

app.post("/api/items", authenticateToken, async (req, res, next) => {
  logResponse("POST /api/items response:", req, res);

  const { item_name, itemName, quantity = 0, company_id, companyId } = req.body;
  const selectedItemName = item_name ?? itemName;
  const selectedQuantity = Number(quantity);
  const providedCompanyId = company_id ?? companyId;

  console.log("POST /api/items request:", {
    user: {
      id: req.user.id,
      company_id: req.user.company_id,
    },
    body: sanitizeBody(req.body),
    parsed: {
      item_name: selectedItemName,
      quantity: selectedQuantity,
      provided_company_id: providedCompanyId,
    },
  });

  if (!selectedItemName) {
    console.log("POST /api/items validation failed:", {
      reason: "missing item_name",
    });
    return res.status(400).json({ message: "item_name is required" });
  }

  if (!Number.isInteger(selectedQuantity) || selectedQuantity < 0) {
    console.log("POST /api/items validation failed:", {
      reason: "invalid quantity",
      quantity,
      parsedQuantity: selectedQuantity,
    });
    return res
      .status(400)
      .json({ message: "quantity must be a non-negative integer" });
  }

  if (
    providedCompanyId !== undefined &&
    Number(providedCompanyId) !== Number(req.user.company_id)
  ) {
    console.log("POST /api/items validation failed:", {
      reason: "company mismatch",
      provided_company_id: providedCompanyId,
      token_company_id: req.user.company_id,
    });
    return res.status(403).json({
      message: "You cannot create items for another company",
    });
  }

  try {
    const [result] = await getPool().query(
      `
        INSERT INTO items (item_name, quantity, company_id)
        VALUES (?, ?, ?)
      `,
      [selectedItemName, selectedQuantity, req.user.company_id]
    );

    console.log("POST /api/items insert result:", {
      insertId: result.insertId,
      affectedRows: result.affectedRows,
    });

    const [items] = await getPool().query(
      `
        SELECT
          id,
          item_name,
          quantity,
          company_id,
          created_at,
          updated_at
        FROM items
        WHERE id = ?
        LIMIT 1
      `,
      [result.insertId]
    );

    return res.status(201).json({
      message: "Item created",
      item: items[0],
    });
  } catch (err) {
    console.log("POST /api/items error:", {
      message: err.message,
      code: err.code,
    });
    return next(err);
  }
});

app.get("/api/items", authenticateToken, async (req, res, next) => {
  try {
    const [items] = await getPool().query(
      `
        SELECT
          id,
          item_name,
          quantity,
          company_id,
          created_at,
          updated_at
        FROM items
        WHERE company_id = ?
        ORDER BY created_at DESC
      `,
      [req.user.company_id]
    );

    return res.json({
      items,
    });
  } catch (err) {
    return next(err);
  }
});

// 404
app.use((req, res) => {
  res.status(404).json({ message: "Not found" });
});

// Error handler
app.use((err, req, res, next) => {
  console.error(err.stack);
  res.status(500).json({ message: "Server error" });
});

export default app;
