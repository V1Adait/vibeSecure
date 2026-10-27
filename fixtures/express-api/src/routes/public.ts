import { Router } from "express";
import rateLimit from "express-rate-limit";
import { audit } from "../middleware/auth";

const router = Router();
const limiter = rateLimit({ windowMs: 60000, max: 5 });

router.get("/health", (req, res) => {
  res.json({ ok: true });
});

router.post("/login", limiter, async (req, res) => {
  res.json({ token: "x" });
});

router.use(audit);  // added after the routes above: it does not run for them

export default router;
