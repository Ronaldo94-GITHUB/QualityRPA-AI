# AutoTask AI Agent

Um agente de IA avançado para automação de tarefas inteligentes, planejamento e execução.

## 📋 Estrutura do Projeto

```
autotask-ai-agent/
├── main.py                      # Ponto de entrada principal
├── agent/                       # Módulo do agente
│   ├── planner.py              # Planejador de tarefas
│   ├── executor.py             # Executor de tarefas
│   └── memory.py               # Gerenciador de memória
├── automation/                  # Módulo de automação
│   ├── file_automation.py       # Automação de arquivos
│   ├── email_automation.py      # Automação de emails
│   └── report_automation.py     # Automação de relatórios
├── ai/                          # Módulo de IA
│   └── ai_assistant.py          # Assistente de IA
├── data/                        # Armazenamento de dados
├── logs/                        # Arquivos de log
├── output/                      # Saída do agente
├── requirements.txt             # Dependências Python
└── README.md                    # Este arquivo
```

## 🚀 Inicialização Rápida

### Pré-requisitos
- Python 3.8+
- pip ou conda

### Instalação

1. Clone ou extraia o projeto:
```bash
cd autotask-ai-agent
```

2. Crie um ambiente virtual (opcional mas recomendado):
```bash
python -m venv venv
# No Windows:
venv\Scripts\activate
# No Linux/Mac:
source venv/bin/activate
```

3. Instale as dependências:
```bash
pip install -r requirements.txt
```

### Executar o Agente

```bash
python main.py
```

## 📦 Componentes Principais

### Agent (agent/)
- **Planner**: Responsável por planejar tarefas complexas
- **Executor**: Executa os passos planejados
- **Memory**: Gerencia o estado e histórico do agente

### Automation (automation/)
- **FileAutomation**: Operações com arquivos
- **EmailAutomation**: Envio e gerenciamento de emails
- **ReportAutomation**: Geração de relatórios

### AI (ai/)
- **AIAssistant**: Interface para modelos de IA e análise inteligente

## 📝 Configuração

Configure as variáveis de ambiente em um arquivo `.env`:

```bash
# .env
OPENAI_API_KEY=your_key_here
SMTP_SERVER=smtp.gmail.com
SMTP_PORT=587
```

## 📊 Logs

Os logs são salvos em `logs/autotask.log` e também exibidos no console.

## 📂 Diretórios

- **data/**: Armazenamento de dados e estado do agente
- **logs/**: Arquivos de log de execução
- **output/**: Relatórios e saídas geradas pelo agente

## 🔧 Desenvolvimento

Para contribuir ou modificar:

1. Instale dependências de desenvolvimento:
```bash
pip install -r requirements.txt
pip install pytest black flake8
```

2. Format e lint:
```bash
black .
flake8 .
```

3. Execute testes:
```bash
pytest
```

## 📄 Licença

MIT License

## 👥 Suporte

Para problemas ou dúvidas, consulte a documentação ou crie uma issue.
