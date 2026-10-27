import express from "express";
import helmet from "helmet";
import adminRouter from "./routes/admin";
import publicRouter from "./routes/public";
import { authenticate } from "./middleware/auth";

const app = express();
app.use(helmet());
app.use((req, res, next) => {
  res.setHeader("x-request-id", "1");
  next();
});
app.use("/api/admin", authenticate, adminRouter);
app.use("/api/public", publicRouter);
app.listen(3000);
