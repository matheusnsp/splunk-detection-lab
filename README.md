# Splunk Detection Lab

Laboratório de detecção de ameaças no **Splunk**, com regras mapeadas ao **MITRE ATT&CK**. Cada detecção é criada e validada com logs de ataques reais do [Splunk Attack Data](https://github.com/splunk/attack_data) e documentada com investigação, escolha de limites, falsos positivos, limitações e resposta ao incidente.

## Objetivo

Praticar o trabalho de um analista SOC: investigar logs, identificar o rastro de um ataque, transformar a investigação em uma regra de detecção e definir como responder quando o alerta disparar.

## Detecções

| ATT&CK | Detecção | Fonte de log | Status |
|---|---|---|---|
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | [Força bruta via RDP](detections/T1110.001-rdp-brute-force/) | Sysmon (Event ID 3) | ✅ Concluída |
| [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | [Dump de memória do LSASS](detections/T1003.001-lsass-access/) | Sysmon (Event ID 10) | ✅ Concluída |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell codificado/ofuscado | Sysmon / PowerShell | 🔜 Próxima |
| [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Tarefa agendada para persistência | Windows Security | 🔜 Planejada |
| [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Persistência por chave Run no registro | Sysmon | 🔜 Planejada |

## Estrutura de cada detecção

- **O ataque**: o que é e por que é perigoso
- **O rastro no log**: quais eventos e campos revelam o ataque
- **Investigação**: o passo a passo das buscas
- **Regra (SPL)**: a busca de detecção, explicada
- **Escolha do limite**: o critério e o equilíbrio entre falso positivo e falso negativo
- **Validação**: como a regra foi testada
- **Falsos positivos e limitações**: o que pode enganar a regra e o que ela não vê
- **Resposta ao incidente**: o que fazer quando o alerta dispara

## Ambiente

- Splunk Enterprise em Docker (macOS, Apple Silicon), acessível apenas localmente
- Splunk Add-on for Sysmon
- Parsing configurado manualmente (`props.conf`) para quebra de eventos e extração de timestamp
- Dados: [Splunk Attack Data](https://github.com/splunk/attack_data)

Como reproduzir o ambiente: [setup/](setup/)

## Repositório

```
splunk-detection-lab/
├── setup/
│   ├── README.md        # como subir o ambiente e importar os dados
│   └── props.conf       # configuração de parsing
└── detections/
    ├── T1110.001-rdp-brute-force/
    │   ├── README.md    # writeup da detecção
    │   ├── detection.spl
    │   └── img/
    └── T1003.001-lsass-access/
        ├── README.md
        ├── detection.spl
        └── img/
```

---

Matheus Neves · [Portfólio](https://www.matheusnsp.com.br) · [LinkedIn](https://www.linkedin.com/in/matheusnsp)
