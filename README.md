# Mapa de ciberataques

Globo 3D com ameaças reais, notícias de cibersegurança e alertas quando há um ataque em Portugal.
Sem servidor de dados, a página mostra uma simulação.

## Ficheiros

| Ficheiro | Para quê |
|---|---|
| `index.html` | a página (globo, painel, notícias, alertas, modo TV) |
| `collector.py` | recolhe ameaças, notícias e alertas e escreve `data/*.json` |
| `server.py` | servidor local: repete a recolha de 10 em 10 min e serve a página |
| `.github/workflows/mapa.yml` | versão pública gratuita no GitHub Pages, atualizada de 15 em 15 min |
| `Iniciar mapa.bat` | abre o mapa neste computador |
| `Ecra escritorio.bat` | abre o mapa em ecrã inteiro (modo quiosque) para a TV |

Só precisa de Python 3, sem bibliotecas extra.

## Ecrã do escritório

1. Duplo clique em **Ecra escritorio.bat**. Arranca o servidor local e abre o Edge em ecrã inteiro em `http://127.0.0.1:8787/#tv`. Para sair: Alt+F4.
2. Quando o site público estiver no ar, edite a linha `set URL=` do `.bat` com o endereço público acabado em `#tv`. A TV deixa de precisar do servidor local.

O `#tv` no fim do endereço liga o modo TV: letra maior, sem controlos nem cursor, e recarrega sozinho de 6 em 6 horas.
Para servir o mapa a outros ecrãs da rede: `python server.py --lan` e abrir `http://IP-DESTE-PC:8787/#tv`.

## Parede de monitores (PC → Blustream → 4 monitores em 2×2)

O Blustream divide a imagem do PC pelos 4 monitores, por isso o Windows vê um só ecrã grande. O endereço com `#parede` dá um desenho próprio para 2×2, sem texto em cima das junções dos monitores:

| Monitor | Conteúdo |
|---|---|
| em cima à esquerda + em baixo à esquerda | o globo, com o nome e o relógio |
| em cima à direita | contadores, alerta de Portugal e destaques de hoje |
| em baixo à direita | países com mais atividade, eventos em direto e faixa de notícias |

**No PC ligado ao Blustream:**

1. Instale o Python 3 (python.org, com a opção "Add python.exe to PATH" marcada).
2. Copie esta pasta para esse PC, incluindo o `keys.json` com as chaves. Também pode usar o OneDrive, se for a mesma conta.
3. Duplo clique em **PaliPali parede.bat**. Arranca o servidor, espera pelos primeiros dados (1 a 3 minutos da primeira vez) e abre o mapa em ecrã inteiro na saída com mais pixels (a do Blustream).
4. Se estiver bem, corra uma vez **Instalar arranque automatico.bat**. O PaliPali passa a abrir sozinho sempre que o Windows arranca.
5. Para parar: **Parar PaliPali.bat**. Não mexe no Edge normal, que usa um perfil à parte.

Enquanto o PaliPali está a correr, o ecrã não adormece. Se o browser ou o servidor fecharem, voltam a abrir em 30 segundos. O registo fica em `%LOCALAPPDATA%\PaliPali\parede.log`.

**Ajustes** (no topo de `PaliPali-parede.ps1`):

- `$ECRA`: se abrir no monitor errado, ponha o número do ecrã do Blustream (o mesmo de Definições → Sistema → Ecrã).
- `$LARGURA_BASE`: se o texto ficar grande ou pequeno demais, suba para letras mais pequenas (ex. 2400) ou desça para maiores (ex. 1600).
- `$URL`: quando o site público estiver no ar, pode apontar para lá (acabado em `#parede`). Assim o PC da parede não precisa de Python.

**Para o PC não reiniciar nem bloquear:** em Definições do Windows, desligue o bloqueio de ecrã e o protetor de ecrã nesse PC, e configure as atualizações para fora do horário de trabalho. Se pedir início de sessão ao arrancar, o arranque automático só corre depois de alguém entrar.

## Publicar para o público (grátis, GitHub Pages)

1. Crie um repositório **público** no GitHub (por exemplo `mapa-ciberataques`) e envie esta pasta para lá. O `keys.json` fica de fora automaticamente. Para as setas, crie os dois Secrets descritos em "Setas reais".
2. No repositório: **Settings → Pages → Build and deployment → Source: GitHub Actions**.
3. Em **Actions**, abra "Atualizar mapa" e carregue em **Run workflow**.
4. Em 2 a 3 minutos o mapa fica em `https://O-SEU-UTILIZADOR.github.io/mapa-ciberataques/`.

Depois disso, o GitHub atualiza os dados de 15 em 15 minutos (às vezes com alguns minutos de atraso).
Se o repositório ficar 60 dias sem alterações, o GitHub suspende os agendamentos. Basta reativá-los em Actions.

## Setas reais (Cloudflare Radar e AbuseIPDB)

As setas só aparecem quando se conhecem a origem e a vítima de um ataque. Isso vem de duas fontes gratuitas que pedem uma chave:

| Fonte | Setas | Como obter a chave |
|---|---|---|
| Cloudflare Radar | país de origem → país alvo dos ataques DDoS travados pela Cloudflare nas últimas 24 h (HTTP e rede) | dash.cloudflare.com → My Profile → API Tokens → Create Token → Custom token, permissão **Account · Radar · Read** (ou o modelo "Read Cloudflare Radar data") |
| AbuseIPDB | IP atacante → país de cada vítima que o denunciou (até 6 por IP), com o tipo de ataque | abuseipdb.com → registar → Account → API → Create Key |

**Neste computador:** abra `keys.json` no Bloco de Notas e cole cada chave no lugar de `COLE_AQUI_…`. O servidor apanha as chaves na recolha seguinte, sem ser preciso reiniciar. O `keys.json` está no `.gitignore` e nunca vai para o GitHub.

**No site público:** no repositório, Settings → Secrets and variables → Actions → New repository secret. Crie `CLOUDFLARE_API_TOKEN` e `ABUSEIPDB_KEY`.

O AbuseIPDB gratuito permite 1 000 consultas por dia. O coletor faz no máximo 25 por recolha e para nas 950. Guarda as respostas durante 48 horas (`abuse-cache.json`), por isso o número de setas vai crescendo ao longo do dia. Dos relatórios guarda só o país, a data e o tipo de ataque, nunca os comentários.

Sem chaves, essas duas fontes aparecem no painel como "falta a chave" e o mapa continua com feixes e raios.

## Fontes

| Fonte | O que dá | No globo |
|---|---|---|
| ransomware.live | vítimas reivindicadas por grupos de ransomware, incluindo o histórico de Portugal | raio a cair no país |
| Feodo Tracker (abuse.ch) | servidores C2 de botnets | feixe, Botnet / C2 |
| DShield (SANS ISC) | IPs que mais atacam sensores no mundo | feixe, Varrimento |
| blocklist.de | força bruta SSH, ataques web, bots, email, VoIP (amostra de 120 por lista) | feixe |
| OpenPhish | onde estão alojados os sites de phishing ativos (amostra de 150) | feixe, Phishing |
| CINS Army | IPs com má reputação (amostra de 250) | feixe, Varrimento |
| The Hacker News, BleepingComputer, The Record, SecurityWeek | notícias internacionais (RSS) | faixa e destaques |
| Google Notícias (Portugal) | notícias portuguesas sobre ciberataques | faixa, destaques e alertas |

Geolocalização dos IPs: ip-api.com, com cache em `geo-cache.json`.

## Alertas de Portugal

Aparecem por cima do globo durante 45 segundos, com o globo a rodar até Portugal. Cada ecrã mostra cada alerta uma vez. Há dois tipos:

- **Reivindicação de ransomware** em Portugal (últimos 14 dias): mostra o setor e o grupo. Se houver notícias que falem do caso, mostra-as também.
- **Notícias portuguesas** sobre um ciberataque (últimas 48 horas): vários jornais sobre o mesmo caso dão um só alerta.

Por defeito, **não se mostra o nome da organização** reivindicada. Estas reivindicações vêm de grupos criminosos e muitas vezes não estão confirmadas. Para uso só interno, pode ligar `SHOW_VICTIM_NAMES = True` em `collector.py`.

## Antes de abrir ao público

- **Licenças das fontes:** o ip-api.com gratuito é só para uso não comercial, e o ransomware.live e o OpenPhish têm condições próprias. Num site público de uma empresa, confirme os termos de cada uma, ou troque a geolocalização por uma base com licença aberta (por exemplo DB-IP Lite, CC BY 4.0).
- As notícias aparecem só com título, fonte e link para o artigo original.

## Acrescentar fontes

Em `collector.py`, escreva uma função que devolva eventos (ver `src_feodo`) e junte-a a `THREATS`. Para notícias, acrescente um RSS a `NEWS_FEEDS`.
Fontes com chave gratuita que valem a pena: AbuseIPDB, ThreatFox/URLhaus (abuse.ch Auth-Key), GreyNoise, AlienVault OTX.
