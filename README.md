# Kiber Agent

Kiber Agent - lokal, on-premise ishlaydigan himoyaviy kiberxavfsizlik agenti.
Tizim tashqi AI API ishlatmaydi va lokal Ollama modeliga ulanadi.

## Imkoniyatlar

- FastAPI backend: `POST /api/v1/scan`
- Streamlit dashboard
- ReAct uslubidagi `CyberAgent`
- Lokal Ollama JSON mode integratsiyasi
- Sof Python tool'lar:
  - `ping_target`
  - `scan_ports`

## Ishga tushirish

```powershell
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Alohida terminalda UI:

```powershell
streamlit run app/ui/streamlit_app.py
```

Ollama uchun standart model `llama3`:

```powershell
ollama pull llama3
```

Modelni almashtirish:

```powershell
$env:OLLAMA_MODEL="deepseek-r1"
```
