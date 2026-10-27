import { Service, make } from "./service";

export function handler(id: string) {
  const svc = make();
  return svc.run(id);
}

export function viaParameter(s: Service) {
  return s.run("x");
}

export function neverResolvable(callback: () => void) {
  callback();
}
