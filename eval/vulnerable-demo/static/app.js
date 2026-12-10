function renderGreeting(name) {
  const target = document.getElementById("greeting");
  if (target) {
    target.textContent = "Welcome, " + (name || "Guest");
  }
}

function runPreviewExpression() {
  const params = new URLSearchParams(window.location.search);
  const expr = params.get("expr");
  if (!expr) {
    return null;
  }
  return eval(expr);
}
