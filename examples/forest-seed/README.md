# Forest Seed — Double-Click Local Starter

> **How the boundary works:** [`the-garden`](https://github.com/common-ground-open/the-garden) (`the-garden.html`) stays strictly **one person, one air-gapped HTML file (`connect-src 'none'`)**. **`examples/forest-seed/`** lives here in **The Forest** as a general-purpose, zero-dependency double-click starter for anyone (individual or small group) who wants to plant a seed, persist notes/CSVs/signed `RFC-0001` packets in local SQLite, and optionally plug in **Ollama**, **LM Studio**, **OpenRouter**, or **OpenAI** (strictly read-only).

## Double-Click to Launch (Zero Installs)

Requires only **Python 3.9+** (standard library only—no `pip install`, no `npm`, no Docker):

* **Windows:** Double-click **`Start Seed.bat`**
* **macOS:** Double-click **`Start Seed.command`** *(run `chmod +x "Start Seed.command"` once if downloaded as a ZIP)*
* **Terminal (any OS):**
  ```sh
  python3 examples/forest-seed/start_seed.py
  ```

Your browser opens at `http://127.0.0.1:8765/`. Local data saves to `examples/forest-seed/seed_data/seed.db` (gitignored).

## Plant the Seed → Grow With Your LLM

1. **Start with nothing:** Plant your first note, or pick **Personal** vs. **Community / Small Group**.
2. **Plug in any LLM (optional, strictly read-only):** Click **Connect LLM** in the top bar:
   * **Air-Gapped (Default):** Zero outbound calls—click **Copy Clean Context** and paste into any AI yourself.
   * **1-Click Presets:** **Local Ollama** (+ auto-detect models), **LM Studio**, **OpenRouter (Paste Key)**, or **OpenAI (Paste Key)**. Optional API keys stay **in RAM only** and are never written to SQLite.
3. **Drop CSV tables or signed `RFC-0001` packets:** Every CSV is pinned by normalized header SHA-256 (pausing on schema drift instead of guessing), every `grove-packet.v1` JSON is verified with strict Ed25519 (§4.7), and every AI reply is scanned mechanically for fabricated `gp1:sha256:...` citations.
