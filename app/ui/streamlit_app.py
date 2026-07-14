"""Streamlit dashboard for the local Kiber Agent backend."""

from __future__ import annotations

import ipaddress
import os

import requests
import streamlit as st


BACKEND_URL = os.getenv(
    "KIBER_AGENT_BACKEND_URL",
    "http://127.0.0.1:8000/api/v1/scan",
)


def is_valid_ip(value: str) -> bool:
    """Return True when the input is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


st.set_page_config(
    page_title="Kiber Agent",
    page_icon="KA",
    layout="wide",
)

st.markdown(
    """
    <style>
    .main .block-container {
        padding-top: 2rem;
        max-width: 980px;
    }
    .kiber-title {
        font-size: 2.2rem;
        font-weight: 700;
        margin-bottom: 0.2rem;
    }
    .kiber-subtitle {
        color: #5c6670;
        font-size: 1rem;
        margin-bottom: 1.5rem;
    }
    .status-panel {
        border: 1px solid #d6dbe1;
        border-radius: 8px;
        padding: 1rem;
        background: #f7f9fb;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown('<div class="kiber-title">Kiber Agent</div>', unsafe_allow_html=True)
st.markdown(
    '<div class="kiber-subtitle">'
    "Lokal Ollama yordamida ichki tarmoq uchun himoyaviy skanerlash paneli."
    "</div>",
    unsafe_allow_html=True,
)

left_column, right_column = st.columns([2, 1])

with left_column:
    target_ip = st.text_input(
        "Maqsadli IP manzil",
        placeholder="Masalan: 192.168.1.10",
        help="Faqat o'zingizga tegishli yoki ruxsat berilgan ichki IP manzilni kiriting.",
    )

    start_scan = st.button(
        "Skanerlashni boshlash",
        type="primary",
        use_container_width=True,
    )

with right_column:
    st.markdown(
        """
        <div class="status-panel">
            <strong>Ishlash tartibi</strong><br>
            Backend: FastAPI<br>
            Agent: ReAct<br>
            Model: Local Ollama<br>
            Tools: ping, socket scan
        </div>
        """,
        unsafe_allow_html=True,
    )

if start_scan:
    if not target_ip or not is_valid_ip(target_ip):
        st.error("Iltimos, to'g'ri IPv4 yoki IPv6 manzil kiriting.")
    else:
        with st.spinner("Skanerlash bajarilmoqda..."):
            try:
                response = requests.post(
                    BACKEND_URL,
                    json={"target_ip": target_ip.strip()},
                    timeout=90,
                )
                response.raise_for_status()
                data = response.json()
            except requests.Timeout:
                st.error("Backend javob berishga ulgurmadi. Timeout qiymatini oshiring.")
            except requests.RequestException as exc:
                st.error(f"Backend bilan ulanishda xatolik: {exc}")
            except ValueError as exc:
                st.error(f"Backend noto'g'ri JSON qaytardi: {exc}")
            else:
                result = data.get("result", data)
                report = result.get("report", {})

                st.success("Skanerlash yakunlandi.")

                metric_columns = st.columns(3)
                metric_columns[0].metric("Target", result.get("target_ip", target_ip))
                metric_columns[1].metric(
                    "Risk",
                    str(report.get("risk_level", "unknown")).upper(),
                )
                metric_columns[2].metric(
                    "Findings",
                    len(report.get("findings", [])),
                )

                st.subheader("Yakuniy hisobot")
                st.json(report)

                st.subheader("To'liq texnik natija")
                st.json(result)
