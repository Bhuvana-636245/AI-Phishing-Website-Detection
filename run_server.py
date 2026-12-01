import os

from waitress import serve
from werkzeug.middleware.proxy_fix import ProxyFix

from web_app import app


# Trust the forwarded client IP and HTTPS scheme
# from Render's reverse proxy.
app.wsgi_app = ProxyFix(
    app.wsgi_app,
    x_for=1,
    x_proto=1
)


# Render provides the PORT environment variable.
PORT = int(os.environ.get("PORT", "10000"))


if __name__ == "__main__":

    print(f"Starting PhishGuard AI on port {PORT}")

    serve(
        app,
        host="0.0.0.0",
        port=PORT
    )
