import jwt from "jsonwebtoken";

export function authenticate(req: any, res: any, next: any) {
  jwt.verify(req.headers.authorization, process.env.JWT_SECRET!);
  next();
}

export function requireRole(role: string) {
  return (req: any, res: any, next: any) => (req.user?.role === role ? next() : res.status(403).end());
}

export function audit(req: any, res: any, next: any) {
  next();
}
