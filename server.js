import dotenv from "dotenv";

dotenv.config();

import app from "./app.js";
import { connectDB } from "./db.js";

const PORT = process.env.PORT || 5000;

// Start server ONLY after DB connects
const startServer = async () => {
  try {
    await connectDB(); 

    app.listen(PORT, () => {
      console.log(`🚀 Server running on http://localhost:${PORT}`);
    });

  } catch (err) {
    console.error("❌ Server failed to start due to DB error");
    process.exit(1);
  }
};

startServer();