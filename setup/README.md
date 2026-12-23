# Setup do ambiente

Como subir o laboratório do zero em um Mac (Apple Silicon). Funciona também em Linux e em Macs Intel.

## 1. Docker

Instale o [OrbStack](https://orbstack.dev) (ou o Docker Desktop com a emulação Rosetta ativada). A imagem do Splunk é x86_64 e roda via emulação no Apple Silicon.

```bash
brew install --cask orbstack
brew install git-lfs && git lfs install
```

## 2. Splunk Enterprise

As portas ficam presas em `127.0.0.1`, para que o Splunk só seja acessível pela própria máquina. A senha precisa ter pelo menos 8 caracteres.

```bash
docker run -d --name splunk --platform linux/amd64 \
  -p 127.0.0.1:8000:8000 -p 127.0.0.1:8088:8088 -p 127.0.0.1:8089:8089 \
  -e SPLUNK_START_ARGS=--accept-license \
  -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
  -e SPLUNK_PASSWORD='TROQUE_ESTA_SENHA' \
  -v splunk-var:/opt/splunk/var -v splunk-etc:/opt/splunk/etc \
  splunk/splunk:latest
```

Aguarde o status `(healthy)` em `docker ps` e acesse http://localhost:8000.

## 3. Add-on e índice

1. Instale o **Splunk Add-on for Sysmon** (Apps → Find more apps).
2. Crie o índice `attack_lab` (Settings → Indexes → New Index).

## 4. Parsing

Sem configuração, o Splunk juntava vários eventos XML em um só e usava a data da importação no lugar da data real do evento. O [`props.conf`](props.conf) resolve os dois problemas: quebra um evento a cada `<Event` e lê o timestamp de `TimeCreated SystemTime`.

```bash
docker cp props.conf splunk:/tmp/props.conf
docker exec -u splunk splunk bash -c "cat /tmp/props.conf >> /opt/splunk/etc/system/local/props.conf"
docker restart splunk
```

## 5. Importar os dados de ataque

O repositório do Splunk Attack Data é grande; baixe só a técnica desejada:

```bash
git clone --filter=blob:none --sparse https://github.com/splunk/attack_data.git
cd attack_data
git sparse-checkout set datasets/attack_techniques/T1110.001
git lfs pull --include="datasets/attack_techniques/T1110.001/**"
```

Cada pasta tem um `.yml` com o `sourcetype` e o `source` corretos. Exemplo para a detecção de força bruta via RDP:

```bash
docker cp datasets/attack_techniques/T1110.001/rdp_brute_sysmon/sysmon.log splunk:/tmp/sysmon.log
docker exec -it -u splunk splunk /opt/splunk/bin/splunk add oneshot /tmp/sysmon.log \
  -index attack_lab -sourcetype XmlWinEventLog \
  -rename-source "XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
```

No Splunk, use o período **All time** nas buscas: os dados são de 2025.
