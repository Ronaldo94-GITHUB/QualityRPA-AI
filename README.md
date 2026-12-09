# QualityRPA AI V1.0

Quality management and workflow automation using Python,
FastAPI, n8n and SMTP.

**QualityRPA AI — Automação Inteligente de Processos da Qualidade**

Desenvolvimento de uma solução de automação de processos utilizando Python, FastAPI e n8n, voltada ao processamento de ocorrências de qualidade, validação de dados, geração de protocolos e envio automático de notificações por e-mail via SMTP.

Implementação de testes automatizados, homologação end-to-end, documentação técnica, controle de versão e publicação da release v1.0.0 no GitHub.

**Tecnologias:** Python, FastAPI, n8n, Pydantic, REST API, SMTP, Pytest e Git.

**GitHub:** github.com/Ronaldo94-GITHUB/QualityRPA-AI

## Overview

QualityRPA automates quality incident processing and
email notifications, reducing repetitive manual tasks.

## Architecture

n8n Webhook -> Python FastAPI -> SMTP Email

## Features

- Quality incident registration
- Input and email validation
- Unique protocol generation
- Automatic notification formatting
- SMTP email delivery
- Automated API tests

## Technologies

- Python 3.12
- FastAPI
- Pydantic
- Uvicorn
- n8n
- Gmail SMTP
- Pytest

## Project Structure

    app/
        __init__.py
        main.py
        processor.py
    n8n/
        qualityrpa-public.json
    tests/
        test_qualityrpa_api.py
    requirements.txt
    README.md

## Installation on Windows

    python -m venv .venv
    .venv/Scripts/python.exe -m pip install -r requirements.txt

## Run the API

    .venv/Scripts/python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000

## API Endpoints

- GET /health
- POST /processar
- GET /docs

## n8n Setup

Install n8n and start the local editor.

    n8n start

Open http://localhost:5678.

Import n8n/qualityrpa-public.json.

Configure your own SMTP credentials and replace
the example sender and recipient addresses.

Execute the workflow in test mode.

## Example Request

POST http://127.0.0.1:5678/webhook-test/qualityrpa-v1

    {
      "nome": "Quality Inspector",
      "email": "recipient@example.com",
      "setor": "Quality",
      "tipo_ocorrencia": "Nonconformity",
      "descricao": "Product outside dimensional tolerance."
    }

## Automated Tests

    .venv/Scripts/python.exe -m pytest tests -q

## Validation Results

- API automated tests: 8 passed
- Webhook integration: PASS
- Python processing: PASS
- SMTP acceptance: PASS
- End-to-end integration: PASS

## Security

SMTP credentials are stored locally in n8n.
Private workflow exports are excluded from Git.
The public workflow is inactive by default.
The demonstration uses a fixed email recipient.

This MVP is intended for local demonstration.
Production deployment requires authentication,
authorization and additional security controls.

## Current Scope

Version 1.0 focuses on deterministic workflow automation.
It does not use an LLM or machine learning model.

## Release

v1.0.0 - Functional MVP
