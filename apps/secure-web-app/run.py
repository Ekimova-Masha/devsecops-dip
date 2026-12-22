"""Development entry point: `python run.py`. Use gunicorn in production."""

from app import create_app

app = create_app()

if __name__ == "__main__":
    # debug stays off: the Werkzeug debugger allows remote code execution.
    app.run(host="0.0.0.0", port=5000, debug=False)
