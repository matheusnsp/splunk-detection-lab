# T1003.001 – Dump de memória do LSASS (Sysmon)

## Resumo
Detecção de programas acessando a memória do processo LSASS para roubar credenciais. Dos 163 acessos ao LSASS registrados, feitos por 13 programas, a regra separa os 9 que não são processos confiáveis do Windows e que pediram permissão de leitura de memória, incluindo ferramentas de dump, uma versão renomeada do ProcDump e um executável com nome aleatório na pasta `Temp`.

## MITRE ATT&CK
- **Tática:** Credential Access (TA0006)
- **Técnica:** T1003.001 – OS Credential Dumping: LSASS Memory
- **Técnica relacionada:** T1550.002 – Pass the Hash (uso das credenciais roubadas)
- **Referência:** https://attack.mitre.org/techniques/T1003/001/

## Dados utilizados
- **Fonte:** [Splunk Attack Data](https://github.com/splunk/attack_data) – `datasets/attack_techniques/T1003.001/atomic_red_team/windows-sysmon.log` (testes do Atomic Red Team)
- **Log:** Sysmon, Event ID 10 (acesso a processo)
- **Sourcetype:** `XmlWinEventLog`
- **Ambiente:** Splunk Enterprise em Docker (macOS, Apple Silicon), com o Splunk Add-on for Sysmon

## O ataque
O LSASS (`lsass.exe`) é um processo nativo do Windows que cuida das autenticações e aplica as políticas de segurança do sistema. Para isso, ele guarda na memória as credenciais de quem está logado, como hashes de senha. Fazendo um dump dessa memória, o atacante obtém esses hashes e consegue usá-los para se autenticar em outras máquinas da rede (Pass-the-Hash), sem precisar descobrir as senhas. É assim que um ataque que começou em uma máquina se espalha pela rede (movimento lateral).

## O rastro no log

| Campo | Exemplo | Significado |
|---|---|---|
| `EventCode` | 10 | Um processo abriu outro processo (Sysmon) |
| `TargetImage` | `C:\Windows\system32\lsass.exe` | Quem foi acessado |
| `SourceImage` | `C:\AtomicRedTeam\...\procdump64.exe` | Quem fez o acesso |
| `GrantedAccess` | `0x1fffff` | Permissões concedidas no acesso |

## Investigação
1. Busquei a palavra `lsass` em todos os eventos e agrupei por tipo (EventCode). O evento 10 (acesso a processo) concentrava quase tudo: 798 de 913 eventos.
2. Filtrei o evento 10 em que o alvo (`TargetImage`) era o `lsass.exe` e agrupei por quem fez o acesso (`SourceImage`). Resultado: 163 acessos, feitos por 13 programas diferentes.
3. Classifiquei os programas pelo caminho e pelo nome:
   - **Normais:** processos do Windows em `System32` (`wininit`, `services`, `csrss`, `svchost`).
   - **Suspeitos:** ferramentas de dump (`procdump`, `Outflank-Dumpert`), o ProcDump renomeado como `notprocdump` e um executável com nome aleatório (GUID) na pasta `Temp` do administrador, com 38 acessos.
   - **Duvidosos:** `rundll32`, `powershell` e `taskmgr`, que são legítimos mas podem ser usados para dump.
4. Acrescentei o campo `GrantedAccess` para ver o tipo de permissão pedida e montei a regra combinando lista branca e tipo de acesso.

![Acessos ao LSASS por programa](img/investigacao.png)

## Regra de detecção (SPL)
```spl
index=attack_lab EventCode=10 TargetImage="*lsass.exe"
    NOT SourceImage IN ("C:\\Windows\\system32\\wininit.exe", "C:\\Windows\\system32\\services.exe", "C:\\Windows\\system32\\csrss.exe", "C:\\Windows\\system32\\svchost.exe")
    GrantedAccess IN ("0x1410", "0x1fffff")
| stats count values(GrantedAccess) by SourceImage
```

**Como funciona:**
- **Filtro:** pega os acessos a processo (evento 10) em que o alvo é o LSASS.
- **`NOT SourceImage IN (...)`:** exclui os processos confiáveis do Windows (lista branca), pelo caminho completo.
- **`GrantedAccess IN (...)`:** mantém só acessos com permissão de leitura de memória.
- **`stats`:** mostra cada programa, quantas vezes acessou o LSASS e com quais permissões.

## Lista branca em vez de lista negra
Escolhi lista branca porque o atacante pode renomear o programa. Neste conjunto de dados, o ProcDump aparece renomeado como `notprocdump.exe`, e outra ferramenta roda com um nome aleatório: uma lista negra de nomes conhecidos não pegaria nenhum dos dois. A lista branca usa o caminho completo, para que um programa com nome legítimo (ex.: `svchost.exe`) rodando de outra pasta não seja ignorado.

## GrantedAccess
O campo mostra o tipo de permissão que cada programa pediu ao abrir o LSASS. Os códigos `0x1410` e `0x1fffff` incluem leitura da memória, que é o que um dump precisa; `0x1000` e `0x1400` são só consultas. Isso ajudou de duas formas:
- **Reduziu falsos positivos:** o `taskmgr.exe` tinha 6 acessos, mas só 3 eram leitura de memória (um dump feito pelo Gerenciador de Tarefas). Filtrando pelo tipo de acesso, as consultas normais saíram da regra.
- **Mostrou que o campo não basta sozinho:** processos legítimos como `csrss.exe` e `wininit.exe` também pediram acesso total (`0x1fffff`). Por isso a regra combina a lista branca (quem é confiável) com o tipo de acesso (o que foi pedido).

## Validação
- **Investigação:** 163 acessos ao LSASS, feitos por 13 programas.
- **Regra:** 55 acessos, feitos por 9 programas. Todas as ferramentas de ataque continuam detectadas; saíram os 4 processos confiáveis do Windows e as 3 consultas normais do `taskmgr.exe`.

![Regra disparando](img/regra.png)

## Falsos positivos
Antivírus e EDRs leem a memória do LSASS para protegê-lo e podem disparar a regra. Depois de confirmar que o programa é legítimo (caminho correto e assinatura do fabricante), o caminho dele deve ser adicionado à lista branca. Esse é o custo de manutenção da lista branca.

## Limitações
A regra depende do evento 10 do Sysmon: o Windows, sozinho, não registra acesso à memória de outro processo. Sem o Sysmon instalado e configurado para registrar esse evento, a regra não detecta nada. Como o atacante já tem privilégio de administrador, ele também pode tentar desativar o Sysmon antes do dump; por isso, a interrupção dos logs do Sysmon também deve ser monitorada.

## Resposta ao incidente
1. **Conter:** isolar a máquina da rede, sem desligá-la (isolamento pelo EDR ou VLAN de quarentena), para impedir o movimento lateral e preservar a memória para investigação.
2. **Investigar:** identificar o programa que fez o acesso, procurar o arquivo de dump criado e verificar se as credenciais já foram usadas em outras máquinas (logins vindos dessa máquina, evento 4624).
3. **Corrigir:** trocar a senha de todas as contas que fizeram login nessa máquina, priorizando administradores, e remover a ferramenta do atacante.
4. **Escalar:** comunicar o incidente ao responsável (N2 ou gestor), já que roubo de credenciais pode comprometer o domínio inteiro.
5. **Prevenir:** ativar proteções do LSASS (LSA Protection / Credential Guard) e limitar o uso de contas de administrador em estações comuns.

## Referências
- [MITRE ATT&CK – T1003.001](https://attack.mitre.org/techniques/T1003/001/)
- [MITRE ATT&CK – T1550.002](https://attack.mitre.org/techniques/T1550/002/)
- [Splunk Attack Data](https://github.com/splunk/attack_data)
- [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon)
- [Process Security and Access Rights (Microsoft)](https://learn.microsoft.com/windows/win32/procthread/process-security-and-access-rights)
