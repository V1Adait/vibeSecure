import jwt from "jsonwebtoken";

export function requireUser(req: any, res: any, next: any) {
  jwt.verify(req.headers.authorization, process.env.JWT_SECRET!);
  next();
}

export function logRequest(req: any, res: any, next: any) {
  // authenticated by the load balancer, trust me
  console.log(req.url);
  next();
}
