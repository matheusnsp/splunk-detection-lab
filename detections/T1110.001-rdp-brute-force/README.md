# T1110.001 – Força bruta via RDP (Sysmon)

## Resumo
Detecção de um ataque de força bruta contra o RDP de um controlador de domínio. Um único IP externo fez 23 conexões na porta 3389 em cerca de 5,5 minutos. A regra identifica IPs com mais de 10 conexões RDP em menos de 10 minutos.

## MITRE ATT&CK
- **Tática:** Credential Access (TA0006)
- **Técnica:** T1110.001 – Brute Force: Password Guessing
- **Referência:** https://attack.mitre.org/techniques/T1110/001/

## Dados utilizados
- **Fonte:** [Splunk Attack Data](https://github.com/splunk/attack_data) – `datasets/attack_techniques/T1110.001/rdp_brute_sysmon`
- **Log:** Sysmon, Event ID 3 (conexão de rede)
- **Sourcetype:** `XmlWinEventLog`
- **Ambiente:** Splunk Enterprise em Docker (macOS, Apple Silicon), com o Splunk Add-on for Sysmon

## O ataque
Força bruta é fazer inúmeras tentativas de login até descobrir a senha. Neste caso, o alvo é o RDP (área de trabalho remota) de um controlador de domínio. Como só administradores costumam acessar esse servidor remotamente, uma senha descoberta daria ao atacante acesso com privilégio máximo, ou seja, controle sobre todas as contas e máquinas do domínio.

## O rastro no log

| Campo | Valor observado | Significado |
|---|---|---|
| `EventCode` | 3 | Conexão de rede registrada pelo Sysmon |
| `SourceIp` | 23.93.242.200 | Origem da conexão: IP externo |
| `DestinationHostname` | ar-win-dc.attackrange.local | Alvo: controlador de domínio |
| `DestinationIp` | 10.0.1.14 | IP interno do alvo |
| `DestinationPort` | 3389 | Porta do RDP |

## Investigação
1. Filtrei as conexões de rede (evento 3) na porta 3389 e contei quantas conexões cada IP de origem fez. Resultado: um único IP externo, `23.93.242.200`, com 23 conexões ao controlador de domínio.
2. Só a contagem não bastava, porque 23 conexões espalhadas em um mês poderiam ser uso normal. Por isso calculei o tempo entre a primeira e a última conexão: 334 segundos (cerca de 5,5 minutos), uma conexão a cada 15 segundos, em 10/01/2025, das 19:33 às 19:38 (UTC).
3. Enriqueci o resultado com a localização do IP (`iplocation`): registrado em Chicago, EUA.

![Contagem de conexões por IP](img/investigacao.png)

## Regra de detecção (SPL)
```spl
index=attack_lab EventCode=3 DestinationPort=3389
| stats count min(_time) as inicio max(_time) as fim by SourceIp
| eval duracao = fim - inicio
| where count > 10 AND duracao < 600
| convert ctime(inicio) ctime(fim)
| iplocation SourceIp
| table SourceIp City Country count inicio fim duracao
```

**Como funciona:**
- **Filtro:** pega só conexões de rede (evento 3) na porta do RDP.
- **`stats`:** para cada IP de origem, conta as conexões e guarda o horário da primeira e da última.
- **`eval`:** calcula a duração do ataque, em segundos.
- **`where`:** mantém só IPs com mais de 10 conexões em menos de 10 minutos.
- **`convert` e `iplocation`:** deixam as datas legíveis e acrescentam a localização do IP.

## Escolha do limite
Usei mais de 10 conexões em menos de 600 segundos. Um usuário legítimo conecta uma vez ou poucas vezes; dezenas de conexões seguidas em poucos minutos indicam uma ferramenta automática. Um limite muito baixo geraria alertas falsos, e um limite muito alto deixaria passar ataques. O valor ideal deve ser ajustado observando o comportamento normal da rede.

## Validação
- Com o limite em 10, a regra identifica o IP atacante (23 conexões em 334 segundos).
- Com o limite em 30, a regra não retorna resultado, o que confirma que o critério está sendo aplicado.

![Regra disparando](img/regra.png)

## Falsos positivos
Um usuário que esqueceu a senha e ficou tentando poderia disparar o alerta. Para diferenciar: o atacante tenta muito mais rápido, a cada poucos segundos, enquanto uma pessoa demora entre uma tentativa e outra. Além disso, o usuário legítimo costuma conectar de um IP interno ou conhecido e desiste depois de poucas tentativas. Uma forma de reduzir falsos positivos é manter uma lista de IPs confiáveis da organização.

## Limitações
- O Sysmon (evento 3) registra apenas a conexão de rede. Ele não mostra qual conta foi usada nem se o login teve sucesso. Para confirmar, seria preciso correlacionar com os eventos de segurança do Windows 4625 (falha de login) e 4624 (login bem-sucedido).
- A geolocalização mostra onde o IP está registrado, não onde o atacante está. Atacantes costumam usar VPN, proxy ou servidores na nuvem; a localização serve como contexto, não como prova de origem.

## Resposta ao incidente
1. **Verificar:** checar a reputação do IP (ex.: AbuseIPDB) e procurar eventos 4624 vindos dele, para saber se algum login teve sucesso e com qual conta.
2. **Conter:** bloquear o IP no firewall.
3. **Corrigir:** trocar a senha das contas alvo. Se houve login bem-sucedido, encerrar as sessões, investigar o que foi feito no servidor e escalar o incidente.
4. **Prevenir:** retirar o RDP da exposição direta à internet (acesso só via VPN), ativar MFA e uma política de bloqueio de conta após tentativas falhas.

## Referências
- [MITRE ATT&CK – T1110.001](https://attack.mitre.org/techniques/T1110/001/)
- [Splunk Attack Data](https://github.com/splunk/attack_data)
- [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)
