const http = require("node:http");
const { URL } = require("node:url");

const port = Number(process.env.PORT || 8081);

function respond(response, status, contentType, body) {
  response.writeHead(status, {
    "Content-Type": contentType,
    "Set-Cookie": "lab_session=demo-session; Path=/",
    "Server": "Apache/2.2.8 (Ubuntu) PHP/5.2.4",
  });
  response.end(body);
}

const server = http.createServer((request, response) => {
  const url = new URL(request.url || "/", `http://${request.headers.host || "localhost"}`);
  if (url.pathname === "/robots.txt") {
    return respond(response, 200, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /admin\nDisallow: /api/debug\n");
  }
  if (url.pathname === "/api/debug") {
    return respond(response, 200, "application/json; charset=utf-8", JSON.stringify({
      mode: "intentionally-vulnerable-local-lab",
      environment: "training",
      requestPath: url.pathname,
    }));
  }
  if (url.pathname === "/admin") {
    return respond(response, 200, "text/html; charset=utf-8", "<h1>Training admin page</h1><p>Intentionally exposed for scanner validation.</p>");
  }
  if (url.pathname === "/search" || url.pathname === "/reflect") {
    const reflected = url.searchParams.get("q") || "";
    return respond(
      response,
      200,
      "text/html; charset=utf-8",
      `<!doctype html><html><body><h1>Local vulnerable test endpoint</h1><form action="/search"><input name="q"><button>Search</button></form><p>Search result: ${reflected}</p></body></html>`,
    );
  }
  if (url.pathname === "/") {
    return respond(
      response,
      200,
      "text/html; charset=utf-8",
      '<!doctype html><html><body><h1>Isolated vulnerability lab</h1><p>Only for authorized local scanner testing.</p><a href="/admin">Admin</a><a href="/api/debug">Debug API</a><a href="/robots.txt">Robots</a><form action="/search"><input name="q"><button>Search</button></form></body></html>',
    );
  }
  return respond(response, 404, "text/plain; charset=utf-8", "Not found");
});

server.listen(port, "0.0.0.0");
