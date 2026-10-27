function start() {
  fetch("/report").then((r) => r.text());
}
start();
