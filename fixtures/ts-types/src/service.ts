export class Repo {
  find(id: string): string {
    return id;
  }
}

export class Service {
  constructor(private repo: Repo) {}

  run(id: string): string {
    return this.repo.find(id);
  }
}

export function make(): Service {
  return new Service(new Repo());
}
