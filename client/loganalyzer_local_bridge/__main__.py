"""Module entrypoint for local bridge."""

import uvicorn


if __name__ == "__main__":
    uvicorn.run("loganalyzer_local_bridge.main:app", host="127.0.0.1", port=8727, reload=False)
