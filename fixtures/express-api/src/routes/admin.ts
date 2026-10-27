import { Router } from "express";
import { audit, requireRole } from "../middleware/auth";

const router = Router();
router.use(audit);

router.get("/users", requireRole("admin"), async (req, res) => {
  res.json([]);
});

export default router;
