# Log Analyzer

**Detector de ataques em logs SSH e web, com painel, triagem de alertas para SOC, avisos imediatos por e-mail e Telegram e login seguro.**

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3-000000?logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?logo=sqlite&logoColor=white)
[![Testes](https://github.com/AurelioAlmeidaB/log-analyzer/actions/workflows/testes.yml/badge.svg)](https://github.com/AurelioAlmeidaB/log-analyzer/actions/workflows/testes.yml)
![399 testes](https://img.shields.io/badge/testes-399-2ea44f)
![Analisador](https://img.shields.io/badge/analisador-sem%20depend%C3%AAncias-555)
![Docker](https://img.shields.io/badge/Docker-HTTPS%20autom%C3%A1tico-2496ED?logo=docker&logoColor=white)

Lê os logs de um servidor Linux (`auth.log` ou journald), de um site (`access.log` do nginx/Apache, com detecções de WordPress) ou de um banco de dados (MySQL, MariaDB, PostgreSQL) e responde às perguntas que importam numa investigação:

1. **Alguém está atacando?** Brute force, SQL injection, varreduras, execução de comandos...
2. **O que está sendo atacado?** Contas, páginas, arquivos.
3. **Algum atacante conseguiu entrar?** É a pergunta mais importante.
4. **Como corrigir?** Passos e configurações prontas para cada ataque encontrado.
5. **Quem precisa saber agora?** Avisa a equipe por e-mail e Telegram em segundos, inclusive se o agente for desligado ou o log for apagado.

**▶ Veja funcionando, sem instalar nada:** [painel de um servidor SSH](https://aurelioalmeidab.github.io/log-analyzer/dashboard.html) · [painel de um site com nginx](https://aurelioalmeidab.github.io/log-analyzer/dashboard_web.html)

---

## Sumário

- [Dois jeitos de usar](#dois-jeitos-de-usar)
- [Começo rápido](#começo-rápido)
- [Como funciona](#como-funciona)
- [O que é detectado](#o-que-é-detectado)
- [Linha de comando](#linha-de-comando)
- [Aplicação web](#aplicação-web)
- [Segurança](#segurança)
- [Testes](#testes)
- [Estrutura do projeto](#estrutura-do-projeto)
- [Colocar em produção](#colocar-em-produção) (guia completo em [DEPLOY.md](DEPLOY.md))
- [Limitações resolvidas](#limitações-resolvidas)
- [Próximos passos](#próximos-passos)
- [Aviso](#aviso)

---

## Dois jeitos de usar

| | Linha de comando | Aplicação web |
|---|---|---|
| **Para quê** | Analisar um arquivo de log agora | Monitorar vários servidores e sites o tempo todo, em equipe |
| **Como** | `python log_analyzer.py arquivo.log` | Navegador, com login e 2FA |
| **Resultado** | Relatório no terminal e painel HTML que abre offline | Painel por aplicação, fila de alertas, histórico, avisos por e-mail e Telegram |
| **Instalação** | Nenhuma: só Python | Flask (`pip install -r requirements.txt`) ou Docker com HTTPS automático |

---

## Começo rápido

### Analisar um log em 10 segundos

```bash
git clone https://github.com/AurelioAlmeidaB/log-analyzer.git
cd log-analyzer
python3 log_analyzer.py sample_auth.log --html painel.html
```

```
=== RELATÓRIO DE ANÁLISE DE LOG ===
Eventos de login: 23  |  Falhas: 21

🚨 ALERTA: login aceito após falhas
   203.0.113.5  (12 falhas, depois sucesso como "root" em Nov 22 02:47:16)

⚠️  Possível brute force (>= 5 falhas em 1 hora, ou >= 20 no total)
   203.0.113.5      12 falhas
   198.51.100.7      7 falhas

🎯 Contas mais atacadas
   root         5
   admin        2
   maria        2
   test         1
   oracle       1
   ... (+10 contas)

📊 Dashboard salvo em painel.html
```

Abra o `painel.html` no navegador para ver o painel completo.

### Subir a aplicação web em 2 minutos

```bash
python3 -m venv .venv                     # no Ubuntu: sudo apt install python3-venv
.venv/bin/pip install -r requirements.txt
.venv/bin/flask --app webapp run
```

Abra http://127.0.0.1:5000, crie sua conta, ative o 2FA com o app autenticador do celular e:

1. Crie uma aplicação (*Servidor Linux* ou *Site/API*).
2. Envie o `sample_access.log` pela página, ou ligue o agente no servidor.
3. Abra o painel e a fila de **Alertas**.
4. Em **Avisos**, ligue o e-mail ou o Telegram.

Para colocar no ar com HTTPS e monitorar servidores de outras pessoas, siga o **[DEPLOY.md](DEPLOY.md)** (Docker, uns 15 minutos).

---

## Como funciona

### Visão geral

```mermaid
flowchart LR
    subgraph srv["Servidor monitorado"]
        L1["/var/log/auth.log"]
        L2["/var/log/nginx/access.log"]
        AG["agent.py"]
        L1 --> AG
        L2 --> AG
    end

    subgraph app["Log Analyzer (Flask + SQLite)"]
        API["/api/ingest"]
        UP["Upload de arquivo"]
        DB[("SQLite")]
        AN["Análise"]
        PA["Painel de ataques"]
        AL["Fila de alertas"]
        API --> DB
        UP --> DB
        DB --> AN
        AN --> PA
        AN --> AL
    end

    AG -- "HTTPS + chave da aplicação" --> API
    PE["Administrador e<br/>analista SOC"] --> PA
    PE --> AL
```

O mesmo motor de análise atende a linha de comando e a aplicação web. Por isso o relatório no terminal e o painel nunca discordam.

### O motor de análise

```mermaid
flowchart LR
    A["linhas do log"] --> B["regex<br/>parse_line"]
    B --> C["eventos<br/>na ordem do log"]
    C --> D["contagens<br/>por IP e conta"]
    D --> E["detecções"]
    E --> F["relatório<br/>painel<br/>alertas"]
```

Cada linha vira um evento (`{"time", "user", "ip", "status"}` no SSH; método, caminho, status e user-agent na web). As detecções percorrem os eventos **na ordem em que aconteceram**.

### Por que a ordem importa

Falhas de login acontecem o tempo todo: robôs varrem a internet testando `root/123456`. Elas mostram que você **está sendo atacado**. Um login **aceito** logo depois de várias falhas do mesmo IP mostra que o ataque **deu certo**.

```
203.0.113.5   ✕ ✕ ✕ ✕ ✕ │ ✕ ✕ ✕ ✕ ✕ ✕ ✕ ✓   12 falhas seguidas, depois entrou    → CRÍTICO
192.0.2.10    ✕ ✕ ✓                          errou a senha 2 vezes e entrou     → normal
                        └─ limite de 5 falhas
```

Uma contagem simples não distingue os dois casos; só a ordem distingue. E o contador **zera a cada login aceito**: sem isso, quem erra a senha duas vezes por dia viraria "atacante" no terceiro dia de um log longo. Esse falso positivo foi encontrado num teste com 104 mil linhas e corrigido.

---

## O que é detectado

### Servidor Linux (SSH, `auth.log`)

| Ataque | Como é reconhecido | Gravidade |
|---|---|:---:|
| Login aceito depois de brute force | login aceito após ≥ 5 falhas **seguidas** do mesmo IP | crítica |
| Atacante mexeu em contas depois de entrar | depois da invasão: conta criada, posta no `sudo`, senha trocada, ou a conta invadida virou root | crítica |
| Brute force | IP com ≥ 5 falhas **em 1 hora**, ou ≥ 20 no total (pega o atacante lento sem acusar quem erra a senha uma vez por dia) | alta |
| Várias contas testadas | ≥ 3 usuários diferentes, inclusive contas que nem existem | média |
| Conta criada ou com acesso de administrador | `useradd`, `usermod`/`gpasswd` no `sudo` sem invasão antes: a equipe confirma quem fez | média |
| Varredura da porta 22 | conexões que fecham sem completar o handshake SSH | baixa |

Formatos aceitos: data clássica do syslog (`Nov 22 02:47:03`) e RFC 3339 (`2026-11-22T02:47:03.123-03:00`, padrão do Ubuntu 24.04), `sshd` e `sshd-session` (OpenSSH 9.8+), IPv4 e IPv6, e as linhas agrupadas pelo rsyslog (`message repeated 5 times: [...]`), que contam como 5 tentativas.

### Site ou API (nginx / Apache, `access.log`)

| Ataque | Exemplo do que é reconhecido | Gravidade |
|---|---|:---:|
| Arquivo sensível exposto | `GET /.env` com resposta **200** | crítica |
| Login aceito depois de brute force | `POST /wp-login.php` com sucesso após ≥ 5 erros seguidos | crítica |
| Execução de comando (RCE) | `;cat /etc/passwd`, `$(id)`, Log4Shell `${jndi:...}`, Shellshock | alta |
| SQL injection | `' OR '1'='1`, `UNION SELECT`, `SLEEP(5)` | alta |
| Path traversal | `../../etc/passwd`, inclusive com dupla codificação `%252e%252e` | alta |
| XSS | `<script>`, `onerror=`, `javascript:` | média |
| Brute force no login | ≥ 5 senhas erradas do mesmo IP no formulário de login | alta |
| **WordPress:** webshell | `.php` na pasta de uploads respondendo **200**: script enviado pelo atacante rodando no servidor | crítica |
| **WordPress:** brute force pelo XML-RPC | ≥ 5 `POST /xmlrpc.php` do mesmo IP (testa centenas de senhas por pedido) | alta |
| **WordPress:** descoberta de usuários | `/?author=1`, `/wp-json/wp/v2/users` | média |
| **WordPress:** procura de plugins vulneráveis | `readme.txt` de ≥ 5 plugins ou temas diferentes | média |
| Varredura | ≥ 20 respostas 404 ou ferramenta de varredura | baixa |

Antes de comparar, o texto é **normalizado** como o servidor vai interpretá-lo, para pegar payloads disfarçados: até três camadas de codificação de URL (`%252527`), entidades HTML (`&#x3C;script`), `\u003c`, comentários SQL no lugar de espaços (`UNION/**/SELECT`, `/*!50000UNION*/`), bytes nulos (`%00`) e UTF-8 malformado (`..%c0%af`). Os testes conferem 22 disfarces e uma lista de requisições normais que **não** podem virar alerta.

### Banco de dados (MySQL, MariaDB, PostgreSQL)

As tentativas de login viram eventos no mesmo formato do SSH, então valem as mesmas regras, inclusive a ordem do log.

| Ataque | Como é reconhecido | Gravidade |
|---|---|:---:|
| Login no banco aceito depois de brute force | `Connect root@IP` (MySQL) ou `connection authorized` (PostgreSQL) depois de ≥ 5 senhas erradas seguidas do mesmo IP | crítica |
| Brute force no banco | `Access denied for user 'root'@'IP'`, `password authentication failed`: ≥ 5 em 1 hora do mesmo IP | alta |
| Banco aberto para a internet | tentativa de login de IP de fora da rede interna (10/8, 172.16/12, 192.168/16, loopback, CGNAT) | alta |
| Várias contas do banco testadas | ≥ 3 contas do mesmo IP, inclusive `role "admin" does not exist` | média |

**O que cada banco precisa gravar:**

- **MySQL 8:** `log_error_verbosity = 3` (senhas erradas).
- **MariaDB:** grava as senhas erradas por padrão nas versões novas.
- **PostgreSQL:** `log_connections = on`, que grava de onde veio cada conexão e as que entraram. Sem isso, a senha errada aparece sem o IP e não vira alerta: nada é inventado.
- **Logins aceitos no MySQL/MariaDB:** só aparecem no general log (`Connect`).

### Qual ferramenta o atacante usou

| Sinal no log | Ferramenta provável |
|---|---|
| Banner SSH `libssh_*` | Hydra |
| Banner SSH `libssh2_*` | Medusa ou Nmap `ssh-brute` |
| Banner SSH `Go` | bot ou scanner escrito em Go |
| Banner SSH `Nmap-SSH2-*` | Nmap |
| User-agent `sqlmap`, `Nikto`, `gobuster`, `WPScan`, `Nuclei`, `ffuf`, `(Hydra)`... | a própria ferramenta |
| User-agent com `${jndi:` ou `() { :; };` | exploit enviado no cabeçalho |
| Intervalo mediano ≤ 3 s entre tentativas | ferramenta automática (ninguém digita tão rápido) |

É uma **estimativa**: banner e user-agent podem ser falsificados. No SSH, o banner do cliente só aparece com `LogLevel DEBUG1` e a porta de destino com `LogLevel VERBOSE` no `sshd_config`.

### MITRE ATT&CK

Cada IP recebe as técnicas correspondentes, com as linhas do log que servem de evidência:

| Técnica | Quando |
|---|---|
| [T1046](https://attack.mitre.org/techniques/T1046/) Varredura de serviço | conexões SSH sem handshake |
| [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Varredura de vulnerabilidades | ferramenta de varredura no user-agent |
| [T1595.003](https://attack.mitre.org/techniques/T1595/003/) Varredura por lista de palavras | muitos 404 ou procura por arquivos sensíveis |
| [T1190](https://attack.mitre.org/techniques/T1190/) Exploração de aplicação pública | SQL injection, XSS, traversal, RCE |
| [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Adivinhação de senha | muitas senhas na mesma conta |
| [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password spraying | muitas contas testadas |
| [T1078](https://attack.mitre.org/techniques/T1078/) Uso de conta válida | login aceito depois de brute force |
| [T1552.001](https://attack.mitre.org/techniques/T1552/001/) Credenciais em arquivos | `.env` ou backup baixado com sucesso |

### Como corrigir

Para cada ataque encontrado, o painel mostra o que fazer, do mais grave para o menos grave, com configurações prontas para copiar. Por exemplo, para brute force no SSH:

```
# /etc/ssh/sshd_config
PasswordAuthentication no
PermitRootLogin no
MaxAuthTries 3
sudo apt install fail2ban
```

As recomendações ficam em [`remediation.py`](remediation.py): login invadido (como investigar), `.env` exposto (o que trocar), SQL injection (consulta parametrizada), path traversal, XSS, RCE, varreduras.

---

## Linha de comando

Só precisa do Python, sem bibliotecas externas. O formato do log é detectado sozinho.

```bash
python3 log_analyzer.py sample_auth.log                          # relatório SSH
python3 log_analyzer.py sample_access.log                        # relatório web
python3 log_analyzer.py sample_postgres.log                      # relatório de banco de dados
python3 log_analyzer.py sample_auth.log --html painel.html       # + painel HTML
python3 log_analyzer.py /var/log/auth.log --limite 10            # outro limite de brute force
python3 log_analyzer.py sample_auth.log --json > analise.json    # análise completa em JSON
```

| Opção | O que faz |
|---|---|
| `--html ARQUIVO` | gera o painel HTML (um arquivo só, abre offline) |
| `--tipo auto\|ssh\|web\|db` | força o formato do log (padrão: detectar) |
| `--limite N` | falhas seguidas para considerar brute force (padrão: 5) |
| `--json` | imprime a análise completa em JSON, para integrar com outras ferramentas |

<details>
<summary>Relatório de um log web (<code>sample_access.log</code>)</summary>

```
=== RELATÓRIO DE ANÁLISE DE LOG (WEB) ===
Requisições: 63  |  Ataques: 28  |  IPs: 6

🚨 ALERTA: ataque com sucesso
   198.51.100.23   GET /.env respondeu 200 (arquivo sensível exposto)
   203.0.113.50    login aceito em /wp-login.php depois de 8 falhas (27/Nov/2026:10:05:43 -0300)

⚠️  Ataques por tipo
   SQL injection            10   (203.0.113.9)
   Senha errada no login     8   (203.0.113.50)
   Arquivo sensível          6   (198.51.100.23)
   Execução de comando       2   (203.0.113.200)
   Path traversal            1   (198.51.100.23)
   XSS                       1   (198.51.100.23)

🔎 Varredura (>= 20 respostas 404)
   198.51.100.77     24 x 404

🛠️  Ferramentas de ataque (pelo user-agent)
   203.0.113.9     sqlmap
   198.51.100.23   Nikto
   203.0.113.50    Hydra
   198.51.100.77   Gobuster

🎯 Caminhos mais atacados
   /produto.php                               10
   /wp-login.php                               8
   /.git/config                                1
   /.env                                       1
   /backup.sql                                 1
```

</details>

### O painel HTML

Um único arquivo, sem dependências, que funciona offline e no celular, nos temas claro e escuro:

- **Veredito** no topo: algum atacante entrou? Como e quando?
- **Origem dos ataques:** cada IP com risco, ferramenta provável e ritmo das tentativas.
- **Alvo:** host, porta, contas que existem e contas inventadas pelo atacante.
- **Como corrigir**, **Ferramentas e técnicas** (MITRE ATT&CK) e **Sequência de eventos por IP**, com o limite marcado.
- **Log completo** com filtros, busca e destaque. Cada evidência leva à linha certa, e o endereço `painel.html#L41` abre direto na linha 41.

Exemplos ao vivo: [SSH](https://aurelioalmeidab.github.io/log-analyzer/dashboard.html) · [web](https://aurelioalmeidab.github.io/log-analyzer/dashboard_web.html)

---

## Aplicação web

### Login seguro

```mermaid
sequenceDiagram
    actor P as Pessoa
    participant LA as Log Analyzer
    P->>LA: e-mail e senha
    LA-->>P: pede o código de 6 dígitos
    P->>LA: código do app autenticador
    LA-->>P: sessão nova, guardada no servidor
```

- **Cadastro** com e-mail e senha: mínimo de 10 caracteres, senhas óbvias recusadas.
- **2FA obrigatório:** QR code para Google Authenticator, Microsoft Authenticator, Authy, 1Password ou Bitwarden. Ao digitar o sexto número, o código é enviado sozinho.
- **8 códigos de recuperação** de uso único, para quem perder o celular, e opção de trocar o app autenticador confirmando a senha.
- **Sessões revogáveis:** a página da conta lista onde você está conectado, com o botão "Encerrar as outras".
- **Esqueci minha senha:** link por e-mail, de uso único e válido por 1 hora. O login continua pedindo o código do app, e todas as sessões abertas caem. A pessoa recebe um aviso por e-mail sempre que a senha muda.

### Organizações e papéis

Cada conta nasce com a sua organização, e as aplicações pertencem a ela. **Quem é de outra organização não vê nada, nem descobre que a aplicação existe** (a resposta é sempre 404).

Para monitorar servidores de várias pessoas (amigos, clientes), crie **uma organização para cada uma** em **Conta → Criar organização**: aplicações, alertas, equipe e avisos ficam totalmente separados.

| Ação | Administrador | Analista SOC |
|---|:---:|:---:|
| Ver aplicações, painéis e logs | ✓ | ✓ |
| Baixar o relatório em JSON | ✓ | ✓ |
| Triar alertas: assumir, mudar status, escrever notas | ✓ | ✓ |
| Enviar arquivo de log | ✓ | |
| Criar e excluir aplicações, ver e trocar chaves, apagar logs | ✓ | |
| Convidar pessoas, mudar papéis, remover membros | ✓ | |
| Ver o registro de atividade (quem fez o quê) | ✓ | |
| Receber avisos por e-mail (cada pessoa escolhe) | ✓ | ✓ |
| Configurar os avisos e o Telegram | ✓ | |

- **Convites:** o administrador gera um link de uso único, válido por 7 dias e só para o e-mail convidado.
- **Cadastro fechado:** com `LA_ALLOW_SIGNUP=0`, ninguém se cadastra sozinho; o convite é o único jeito de criar conta, e só com o e-mail convidado.
- **Mudanças valem na hora:** mudar o papel ou remover alguém não espera a pessoa sair.
- A organização **sempre tem pelo menos um administrador**.
- O servidor confere o papel em cada ação. Esconder os botões na interface é só usabilidade, não a proteção.

### Monitorar uma aplicação

1. **Nova aplicação:** escolha *Servidor Linux (SSH)*, *Site ou API (nginx/Apache)* ou *Banco de dados (MySQL/MariaDB/PostgreSQL)* e copie a chave, que aparece uma vez só.
2. **Para testar agora:** envie um arquivo de log pela página (até 10 MB). Reenviar o mesmo arquivo não duplica linhas.
3. **Para monitorar sempre:** rode o agente no servidor:

```bash
curl -fsSO https://seu-log-analyzer/agent.py
export LA_CHAVE="la_..."
python3 agent.py --servidor https://seu-log-analyzer --arquivo /var/log/auth.log
```

O agente (`agent.py`) usa só a biblioteca padrão e:
- envia as linhas novas a cada 5 segundos;
- continua de onde parou depois de reiniciar, sem duplicar nem perder linhas;
- percebe rotação de log (logrotate);
- tenta de novo, com espera crescente, se o servidor cair;
- recusa redirecionamentos, para nunca entregar a chave a outro servidor;
- **dá sinal de vida a cada minuto**, mesmo sem linhas novas: se ele parar, a equipe é avisada;
- **avisa quando o log é zerado ou apagado** no servidor, o jeito mais comum de esconder uma invasão.

**Instalar como serviço (recomendado):** a página da aplicação gera os comandos prontos de um serviço systemd que volta sozinho depois de reiniciar, roda sem ser root (usuário dinâmico, só com leitura dos logs) e guarda a chave num arquivo que só o root lê.

| Opção do agente | O que faz |
|---|---|
| `--servidor URL` | endereço do Log Analyzer |
| `--arquivo CAMINHO` | log a monitorar |
| `--chave` | chave da aplicação (prefira a variável `LA_CHAVE`: um argumento aparece em `ps`) |
| `--intervalo S` | segundos entre verificações (padrão: 5) |
| `--uma-vez` | envia o que houver de novo e sai |
| `--do-fim` | na primeira execução, ignora o conteúdo antigo |
| `--journald` | lê o journal do systemd em vez de um arquivo (servidores sem `/var/log/auth.log`: Fedora, Arch, RHEL, Debian mínimo) |
| `--vigiar` | confere a cada 5 min os arquivos críticos (passwd, shadow, sudoers, chaves SSH, cron, serviços, ld.so.preload); só saem caminho, hash e nomes de conta e chaves que mudaram |
| `--vigiar-arquivo CAMINHO` | mais um arquivo (ou padrão com `*`) para vigiar |
| `--atualizar` | troca-se pela versão publicada, só se estiver assinada com a chave embutida e for mais nova (o timer do systemd roda todo dia) |
| `--bloquear` | aplica no firewall (nftables, tabela própria) os IPs bloqueados pelo painel; precisa de `CAP_NET_ADMIN` |
| `--isca CAMINHO` | arquivo isca: quem o abrir é avisado (rearme com `touch`) |
| `--identificador NOME` | com `--journald`: programa a ler (repita para vários; padrão: sshd, sudo, su, useradd, usermod, passwd...) |

### Triagem de alertas

Cada tipo de ataque vindo de um IP vira um **alerta**, como *"Brute force no SSH — 203.0.113.5"*. A página **Alertas** é a fila de trabalho do SOC, e o menu mostra quantos alertas são novos.

```mermaid
stateDiagram-v2
    state "Novo" as Novo
    state "Em análise" as EmAnalise
    state "Resolvido" as Resolvido
    state "Falso positivo" as FalsoPositivo

    [*] --> Novo: ataque detectado
    Novo --> EmAnalise: Assumir
    EmAnalise --> Resolvido: com nota
    EmAnalise --> FalsoPositivo: com nota
    Novo --> Resolvido: com nota
    Novo --> FalsoPositivo: com nota
    Resolvido --> Novo: o ataque voltou
```

- **Fechar exige uma nota** dizendo o que foi visto e feito, para quem investigar depois.
- **Reabre sozinho:** um alerta resolvido volta para *Novo* se o ataque acontecer de novo depois da decisão. Um falso positivo continua fechado; só os números são atualizados.
- **Cada alerta mostra:**
  - as linhas do log que são a evidência, com link para a linha no painel;
  - como corrigir;
  - o histórico completo: quem assumiu, quem mudou o status e as notas.
- **Filas por status**, com filtros de gravidade, aplicação e "só os meus", ordenadas da mais grave para a menos grave.
- **No painel de ataques,** cada IP mostra o status da triagem e leva ao alerta.
- **Botnet não enche a fila:** um ataque não crítico vindo de mais de 100 IPs vira um alerta só, com a lista dos IPs. Invasões (crítico) continuam uma por IP.

### Avisos imediatos

Um alerta na fila não adianta se ninguém olha. A página **Avisos** manda para a equipe, por **e-mail** e **Telegram**:

| Evento | Quando avisa |
|---|---|
| Ataque no que o agente envia | gravidade escolhida pela organização; o padrão é só **crítico** (invasão provável), para não virar barulho |
| **Agente sem sinal** | depois de 30 min, configurável (10 min a 3 h); avisa também quando ele volta e quanto tempo ficou fora |
| **Log zerado ou apagado** no servidor | sempre |

```mermaid
flowchart LR
    A[agente] -->|linhas e sinal de vida| B[análise]
    B --> C[alerta novo ou reaberto]
    D[verificador a cada 30 s] -->|agente sem sinal| C
    C --> E{grave o bastante?}
    E -->|sim| F[resumo da organização<br/>no máximo a cada 5 min]
    F --> G[e-mail para quem quer receber]
    F --> H[Telegram da equipe]
```

- **Um resumo, não uma enxurrada:** um ataque de 50 IPs vira uma mensagem, com os mais graves primeiro, o primeiro passo de como corrigir e o link para cada alerta.
- **Agente parado e log apagado viram alertas** na fila de triagem, como os outros. Marcar como falso positivo (ex.: logrotate com `copytruncate`) faz parar de avisar.
- **Entrega conferida:** cada envio fica em *Entregas recentes*; se todos os canais falham, o aviso continua pendente e é tentado de novo, e a falha aparece em destaque.
- **Arquivo enviado à mão não avisa:** quem enviou já está vendo o resultado.
- **Telegram:** cada organização usa o próprio bot (@BotFather). O token fica cifrado no banco e não volta para a tela. A mensagem leva o nome da aplicação, o ataque e o IP, nunca linhas do log.

### Responder a uma invasão

Todo alerta crítico abre uma **página de resposta ao incidente**, que responde sem rodeios as três perguntas da hora do susto.

**1. É invasão mesmo?** Um veredito em destaque, com os sinais que levaram a ele:

| Veredito | Quando |
|---|---|
| **Invasão confirmada** | há prova de ação lá dentro: conta criada, `sudo` ou root depois do login, webshell rodando, arquivo sensível baixado |
| **Invasão provável** | login aceito depois de várias senhas erradas seguidas do mesmo IP |
| **Log adulterado** | o selo de integridade das linhas guardadas quebrou |
| **Tentativa de ataque** | ataques sem sucesso |

- **Sinais a favor:** ritmo de máquina ("uma tentativa a cada 1,0 s: ninguém digita tão rápido"), ferramenta reconhecida (Hydra), contas testadas, sessão aberta, o mesmo IP em outras aplicações.
- **Sinais que pedem cautela:** IP da rede interna, ritmo humano, alerta já marcado como falso positivo.

**2. O que aconteceu?** As fases do ataque lado a lado, cada uma com as linhas do log:

- reconhecimento;
- tentativas;
- **acesso**;
- **depois de entrar**.

Um gráfico mostra as tentativas no tempo, com uma marca vermelha no login aceito: a "subida" de barras seguida da marca é o desenho do brute force que deu certo.

**3. O que eu faço agora?** Um roteiro de resposta para cada tipo de invasão, nas fases do NIST SP 800-61: **conter, investigar, erradicar, recuperar e aprender**. Há roteiros para:

- servidor (SSH);
- webshell;
- arquivo vazado;
- conta do site;
- banco de dados;
- log adulterado.

Cada passo:

- traz os comandos prontos e atalhos (baixar evidências, tudo do IP, bloquear, avisos);
- fica registrado com quem fez e quando, com uma barra de progresso;
- quando é o primeiro marcado, o alerta passa para *em análise*.

**Boas práticas que o sistema cobra:**

- **Revisão pós-incidente:** causa raiz, lições e se houve dados pessoais expostos (com o lembrete da LGPD: 3 dias úteis para avaliar a comunicação à ANPD).
- **Uma invasão só pode ser marcada como resolvida com a causa raiz registrada:** sem saber por onde entrou, a porta continua aberta.
- **Relatório do incidente** pronto para imprimir ou salvar em PDF, com o veredito, as fases, os passos feitos, a revisão e o histórico, para entregar ao dono do servidor.
- **Invasões em andamento** no topo das listas de alertas e de aplicações, a pior primeiro. Login e conta criada pelo mesmo IP aparecem como uma invasão só.
- **Aviso mais claro:** quando há prova, o e-mail e o Telegram começam com *INVASÃO CONFIRMADA* e o link leva direto à página de resposta.
- **Guia** (no menu):
  - a **prontidão** da organização, conferida nos dados: avisos chegando, mais de uma pessoa avisada, teste feito, agentes dando sinal, selo intacto, invasões sem resposta, revisões feitas;
  - a tabela "é invasão ou só tentativa?";
  - o que fazer na hora, o que **não** fazer e o que deixar pronto antes de precisar.

### Arquivos críticos e iscas

O que os logs não mostram.

**Arquivos críticos** (agente com `--vigiar`, já incluído no serviço dos servidores): a cada 5 minutos o agente confere

- `passwd`, `shadow`, `group` e `sudoers`;
- chaves SSH (`authorized_keys` do root e dos usuários);
- `cron`, serviços do systemd e `sshd_config`;
- `/etc/ld.so.preload`.

| Mudança | Alerta |
|---|---|
| Conta nova com UID 0 (outro root), chave nova no `authorized_keys` do root, `/etc/ld.so.preload` criado (técnica de rootkit) | **crítico**, e a invasão fica *confirmada* |
| Qualquer outra mudança: sudoers, chaves de usuários, cron, serviços, configuração do SSH | alto (pode ser manutenção: a equipe confirma) |

**O conteúdo nunca sai do servidor:**

- vão só o caminho, o tipo de mudança e, para `passwd` e `authorized_keys`, os nomes de conta e as impressões das chaves públicas que mudaram;
- o `shadow` é conferido pelo hash ou pelo tamanho e pela data, nunca lido para fora;
- no serviço, o agente ganha só a permissão de **ler** arquivos (`CAP_DAC_READ_SEARCH`), sem virar root.

**Iscas** (página *Iscas*): coisas que só um invasor usaria. Qualquer uso é alerta, sem falso positivo.

| Isca | Como funciona | Alerta |
|---|---|---|
| **Credencial isca** | usuário e senha falsos e aleatórios para deixar num arquivo do servidor (ex.: `/root/backup.env`). Alguém tentou entrar com eles (SSH, banco, site): leu o arquivo | crítico, invasão *confirmada* |
| **Endereço isca** | caminho que não existe, citado só no `robots.txt` ou num comentário do HTML. Alguém foi até ele: está vasculhando o site | alto |
| **Arquivo isca** | arquivo que ninguém deveria abrir (agente com `--isca`). O agente percebe a leitura pelo horário de acesso do Linux | crítico |

Só administradores veem o texto das iscas: o analista sabe que elas existem, mas não quais são, e o texto também não vai no histórico nem nos avisos.

### Bloqueio pelo painel

Um clique em **Bloquear em todos os servidores**, no alerta, na resposta ao incidente ou em *Bloqueios*, bloqueia o IP em todos os servidores da organização em até 1 minuto. O prazo pode ser 24 horas, 7 dias, 30 dias ou até desbloquear.

- **O agente recebe só a lista de IPs, nunca comandos:** com `--bloquear`, ele a aplica numa tabela própria do nftables (`inet log_analyzer`), numa transação só, sem mexer nas regras do servidor. Cada IP é conferido antes de entrar no firewall.
- **Proteções:**
  - IP da rede interna é recusado;
  - o seu IP e o de quem da equipe está conectado são recusados;
  - o agente nunca bloqueia o próprio Log Analyzer, senão não receberia o desbloqueio;
  - `sudo nft delete table inet log_analyzer` desfaz tudo na hora.
- **Bloqueio automático** (desligado por padrão): invasões e iscas que chegam pelo agente bloqueiam o IP por 7 dias, sozinhas.
- **Testado num firewall de verdade** (nftables num namespace de rede):
  - o IP bloqueado é cortado e os outros continuam passando;
  - aplicar de novo não duplica regras;
  - desbloquear libera.
- **No servidor**, o serviço "com bloqueio pelo painel" ganha só a permissão de rede (`CAP_NET_ADMIN`), sem virar root.

### Primeira vez de um IP numa conta

Senha vazada entra sem brute force: o login simplesmente dá certo. O Log Analyzer aprende de onde cada conta costuma entrar (SSH, banco, formulário do site) e alerta quando ela entra de um lugar novo. É **alto** para root, admin, postgres e parecidas, e **médio** para as outras.

Para não virar barulho:

- a primeira análise e os uploads só ensinam;
- a mesma rede (/24 ou /48) não conta como nova;
- um login de invasão não gera alerta duplicado, e o IP do atacante nunca vira lugar "conhecido";
- IPs não vistos há um ano são esquecidos.

### Resumo semanal

Toda segunda às 8h (no fuso de `LA_FUSO`), por e-mail e Telegram:

- alertas novos e resolvidos na semana, e os críticos pelo título;
- o que está aberto agora e os IPs bloqueados;
- linhas recebidas e o estado do agente de cada aplicação;
- a prontidão da organização.

Mostra que o monitoramento está vivo mesmo numa semana tranquila. Leva só números e títulos, sem IP, conta ou linha de log. A página Avisos tem a prévia e o botão *Mandar agora para mim*. O primeiro resumo sai na segunda depois da instalação, com uma semana inteira de dados.

### Investigar um incidente

Quando um amigo é atacado, o que estava no log precisa continuar valendo como prova.

- **Selo de integridade:**
  - **O selo:** cada linha recebida leva um HMAC-SHA256 encadeado com o da linha anterior, com uma chave que só o servidor tem.
  - **O que ele pega:** alterar, apagar ou inserir uma linha direto no banco quebra a cadeia. O começo, o fim e a quantidade de linhas também são assinados.
  - **A conferência:** roda sozinha uma vez por dia e na hora, pelo botão **Conferir agora**. Se a cadeia quebrar, abre o alerta crítico *Log adulterado* e avisa a equipe.
- **Pacote de evidências** (botão no alerta): um `.zip` com
  - o alerta e o histórico completo da triagem;
  - as linhas daquele IP, com o selo de cada uma;
  - a conferência da cadeia;
  - um `SHA256SUMS` dos arquivos.

  O hash do pacote fica no registro de atividade, para provar depois qual pacote saiu e quando.
- **Tudo de um IP:** uma página com os alertas e as linhas daquele IP em todas as aplicações da organização, na ordem em que chegaram.
- **Bloquear:** comandos prontos para `ufw`, `iptables`/`ip6tables`, `fail2ban` e nginx. O IP vem do log, que o atacante escreve, então só entra no comando depois de validado.

### Dados da organização (LGPD)

Logs têm dados pessoais (IPs, nomes de usuário). Na página **Equipe**:

- **Retenção:** escolha 30 dias, 90 dias, 180 dias, 1 ano ou sem prazo. As linhas mais antigas saem sozinhas, de hora em hora, e o selo continua fechando.
- **Baixar todos os dados:** um `.zip` com membros, aplicações, alertas, histórico, atividade e logs, sem chaves, senhas ou tokens.
- **Excluir a organização:** pede o nome e a senha e apaga tudo em cascata. As contas dos membros continuam.

### Proteção da sua conta

A conta que entra em todas as organizações é o alvo mais valioso.

- **Ações perigosas pedem o código do app de novo:**
  - excluir aplicação ou organização;
  - trocar a chave do agente e apagar logs;
  - ligar o bloqueio automático;
  - tornar alguém administrador (promover ou convidar);
  - mudar os avisos e o Telegram;
  - excluir isca e excluir a própria conta.

  Quem roubou só o cookie da sessão não consegue apagar provas, calar ou desviar os avisos, nem se dar poderes. Códigos errados têm limite de tentativas.
- **Aviso de login novo:** quando a conta entra de uma rede ou navegador nunca visto, ou com um código de recuperação, sai um e-mail com hora, IP e navegador. O link **"Não fui eu"** derruba na hora todas as sessões. Ele vale 7 dias e uma vez só, e o token sai do endereço ao ser aberto.
- **Limite por chave do agente:**
  - por padrão, 60 mil linhas e 600 envios por minuto, ajustável por aplicação;
  - uma chave vazada não inunda o sistema nem cria alertas falsos em massa;
  - o excesso recebe "espere N segundos" (429): o agente de verdade espera e não perde linha;
  - vira o alerta "chave pode ter vazado", no máximo uma vez por hora.

### Agentes: versão e atualização assinada

- **Versão de cada agente no painel**, com aviso de desatualizado e item na prontidão.
- **Atualização automática, mas só do que você assinou:** um timer do systemd (`log-analyzer-atualizador`) roda `agent.py --atualizar` todo dia e troca o agente só se
  - o arquivo estiver **assinado com a chave Ed25519** embutida no agente instalado;
  - a versão for **mais nova** (uma versão velha assinada não serve: protege contra rebaixamento).
- **A chave privada não fica no servidor:** fica com quem publica, em `~/.config/log-analyzer/`. Mesmo quem invadir o Log Analyzer não consegue mandar um agente falso para os servidores dos amigos.
- **O agente que fica rodando continua sem poder mudar o próprio código:** quem troca o arquivo é o atualizador, num serviço separado e isolado.
- **Verificação sem dependências:** a assinatura é conferida com a implementação de referência da RFC 8032, só com a biblioteca padrão. Ela foi testada contra os vetores oficiais da RFC e contra a biblioteca `cryptography`.
- **A CI recusa um `agent.py` que mudou sem ser assinado de novo.**

Chave pública de assinatura do agente (confira se é a mesma que a página da aplicação mostra):

```
f0pz9efZVp4U5ywQXEl0I5galyJV8HDkFcs9Swn8/AI=
```

Para publicar uma versão nova do agente:

1. Mude o `agent.py` e aumente `AGENT_VERSION`.
2. Rode `python deploy/assinar_agente.py`, que usa a chave privada.
3. Faça o commit do `agent.py` e do `agent.py.sig`.

### Privacidade: o que nunca sai

Uma ferramenta que guarda os logs dos seus amigos precisa provar que não vaza nada. Cada ponto abaixo tem teste automático:

| Garantia | Como |
|---|---|
| **Outra organização não vê nem muda nada** | um teste percorre **todas as rotas** da aplicação (as futuras entram sozinhas) como anônimo e como usuário de outra organização, com os IDs da vítima: nenhum dado aparece e nada muda |
| **Tokens fora do endereço** | o link de nova senha guarda o token na sessão e redireciona para `/senha/nova`; o log do Caddy troca tokens de convite e de nova senha por `[oculto]` e não grava `Cookie`, `Authorization` nem `Referer` |
| **Nada em cache** | toda resposta, inclusive os `.zip` de evidências e de exportação, sai com `Cache-Control: no-store` (num computador emprestado, o próximo usuário não acha nada) |
| **Avisos sem detalhe privado** | e-mail e Telegram (um serviço de fora) não levam nomes de conta, chaves, caminhos nem o texto das iscas: só o tipo do alerta, a aplicação e o link |
| **Logs do servidor sem e-mail** | e-mails aparecem mascarados (`a***@exemplo.com`) |
| **Chave do agente fora do histórico** | os comandos de instalação pedem a chave (`read -s`): ela não aparece na tela nem fica no `~/.bash_history`; `--chave` na linha de comando gera aviso (apareceria no `ps`) |
| **Estado do agente só do dono** | arquivo `600`, pasta `700`, e `UMask=0077` no serviço |
| **Dados velhos somem** | tentativas de login (1 dia), sessões vencidas, links de senha usados, convites vencidos (30 dias) e registro de atividade (1 ano) são apagados sozinhos |
| **Excluir a própria conta** | em *Conta*: some o e-mail, a senha, o 2FA, as sessões e as organizações em que a pessoa estava sozinha, com tudo dentro |
| **Repositório público limpo** | o histórico do Git inteiro foi conferido: nenhuma chave, token, senha, e-mail pessoal ou caminho da máquina; commits com o e-mail anônimo do GitHub; varredura de segredos do GitHub ligada; Dependabot para atualizações de segurança |
| **Imagem Docker sem segredos** | nenhum `.env`, banco ou chave dentro da imagem; tudo entra por variável de ambiente na hora de rodar |

---

## Segurança

Uma ferramenta de segurança precisa ser segura. Proteções implementadas:

| Área | Proteção |
|---|---|
| Senhas | hash **scrypt**; nunca guardadas em texto |
| 2FA | TOTP (RFC 6238), validado com os vetores oficiais; tolera ±30 s; o mesmo código não serve duas vezes |
| Segredo do 2FA | **cifrado no banco** (Fernet: AES + HMAC, chave derivada por HKDF da chave do servidor): quem copia só o banco não gera os códigos de ninguém |
| Códigos de recuperação | uso único, guardados com **HMAC** e a chave do servidor: quem copia só o banco não consegue testá-los |
| Links por e-mail | nova senha e convite usam o endereço configurado em `LA_PUBLIC_URL`, nunca o cabeçalho `Host` do pedido (que o atacante controla); link de senha vale 1 hora, uma vez |
| Brute force no próprio login | 5 senhas erradas por conta ou 20 por IP em 15 min bloqueiam; 5 códigos 2FA errados por conta em 15 min; 10 tentativas de cadastro por IP por hora |
| Enumeração de contas | mesma mensagem e mesmo tempo de resposta para "e-mail não existe" e "senha errada" |
| Sessões | guardadas no servidor; sair, trocar a senha ou "encerrar as outras" revoga de verdade; terminam após 2 h sem uso ou 12 h no total |
| Cookie | `HttpOnly`, `SameSite=Lax`, `Secure` com HTTPS; sessão nova a cada login (contra fixação) |
| CSRF | token em todo formulário |
| XSS | escape automático nos templates; **CSP com nonce**, sem `unsafe-inline`; o texto do log, que vem do atacante, nunca vira HTML |
| Clickjacking e afins | `frame-ancestors 'none'`, `X-Frame-Options`, `nosniff`, HSTS com HTTPS |
| Isolamento entre organizações | toda consulta junta o recurso com a participação da pessoa; o papel é conferido no servidor |
| Chaves de API e convites | gerados com `secrets`, guardados só como hash, mostrados uma vez |
| Redirecionamento aberto | `?next=` só aceita caminhos do próprio site, inclusive contra `/\site.com` |
| ReDoS e linhas hostis | nenhuma regex tem repetição ambígua; uma linha hostil de 64 KB é analisada em milissegundos; `message repeated N times` tem teto de 10 mil |
| Arquivo do banco | permissão `600`: outros usuários da máquina não leem |
| Agente | não segue redirecionamentos (o `urllib` repassaria a chave ao novo endereço); como serviço, roda sem root e só lê os logs |
| Token do Telegram | cifrado no banco como o segredo do 2FA (e recifrado na troca de chave); validado antes de entrar na URL, que é fixa: não dá para fazer o servidor acessar outro endereço (SSRF) |
| Comandos de instalação | o endereço vem de `LA_PUBLIC_URL`, não do cabeçalho `Host`, e o nome da aplicação não entra no serviço: nada que outra pessoa digitou vira comando de root |
| Integridade do monitoramento | agente parado e log zerado ou apagado viram alerta e aviso; as linhas já enviadas ficam fora do servidor monitorado |
| Integridade dos logs | selo HMAC encadeado em cada linha, com começo, fim e contagem assinados; conferência diária; linha sem selo nunca é selada depois (seria adulteração) |
| Backup | cifrado com AES-256-GCM em blocos numerados (alterar, cortar ou reordenar é percebido), conferido depois de criar e antes de restaurar |
| Produção | o site confere a própria configuração ao iniciar e recusa subir inseguro; só a primeira conta se cadastra sem convite |
| Contêiner | sem root, sistema de arquivos só leitura, sem capacidades extras, `no-new-privileges`; só o Caddy (HTTPS) fica exposto |

### Revisão de segurança

A própria aplicação foi atacada durante o desenvolvimento. Estas falhas foram encontradas, corrigidas e ganharam teste em [`tests/test_security.py`](tests/test_security.py):

| Gravidade | Falha encontrada | Correção |
|---|---|---|
| Alta | **ReDoS:** um único pedido com `union/**/ /**/ ...` no endereço travava a análise por mais de 10 s | padrão de comentário SQL sem ambiguidade |
| Alta | O agente **entregava a chave de API** ao seguir um redirecionamento 301/302/303 para outro servidor | o agente recusa redirecionamentos |
| Média | Sair da conta não invalidava o cookie: uma cópia dele continuava valendo por 8 h | sessões guardadas e revogadas no servidor |
| Média | Trocar a senha não derrubava as sessões abertas em outros navegadores | a troca encerra todas as outras |
| Média | `?next=/\site.com` mandava a pessoa para outro site depois do login | validação recusa a barra invertida |
| Média | O limite do cadastro só contava os cadastros que deram certo, permitindo testar e-mails sem limite | toda tentativa conta |
| Média | Códigos de recuperação em SHA-256 puro (~49 bits) podiam ser quebrados a partir de uma cópia do banco | HMAC com a chave do servidor |
| Baixa | Banco criado com permissão `644` | permissão `600` |
| Baixa | Regex do banner SSH com custo quadrático | padrão linear |
| Alta | O link de nova senha era montado com o cabeçalho `Host` do pedido: um atacante pedia a senha da vítima com `Host: site-dele` e o token ia para o domínio dele (*password reset poisoning*) | links só com `LA_PUBLIC_URL` |
| Alta | Uma linha `message repeated 50000000 times` (120 bytes) esgotava a memória do servidor | teto de 10 mil repetições por linha |
| Média | E-mail de convite com quebra de linha derrubava a página (erro 500) | validação do e-mail e recusa de cabeçalhos inválidos |

---

## Testes

```bash
python3 -m unittest -v                 # analisador, agente e 2FA: sem dependências
.venv/bin/python -m unittest -v        # tudo, inclusive a aplicação web
.venv/bin/pip install playwright && .venv/bin/python -m playwright install chromium   # para os testes de interface
```

As ferramentas de qualidade ficam em `requirements-dev.txt`:

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m coverage run --branch --source=. --omit="tests/*" -m unittest && .venv/bin/python -m coverage report
.venv/bin/ruff check --select F,E9,PLE .
.venv/bin/bandit -r . -x ./tests,./.venv -lll
```

**Integração contínua:** a cada envio e a cada pull request, o [GitHub Actions](https://github.com/AurelioAlmeidaB/log-analyzer/actions/workflows/testes.yml) roda:

| Verificação | O que garante |
|---|---|
| Analisador sem dependências | os testes passam só com a biblioteca padrão, e a linha de comando funciona nos logs de exemplo |
| Testes completos no Python 3.11, 3.12, 3.13 e 3.14 | os 399 testes, a análise estática e cobertura de pelo menos 85% |
| Segurança | bandit sem achados de gravidade alta e pip-audit sem vulnerabilidades conhecidas, inclusive nas bibliotecas de produção |
| Interface no navegador | Chromium de verdade (Playwright) cadastra com 2FA, envia log, abre o painel, faz a triagem, baixa evidências e confere as telas no celular; qualquer erro de JavaScript ou da CSP reprova |
| Imagem Docker | a imagem é construída, sobe só leitura e sem root, e precisa ficar saudável; a configuração do `docker compose` é validada |

**399 testes:**

| Arquivo | Testes | O que cobre |
|---|:---:|---|
| `test_log_analyzer.py` | 45 | regex, ordem do log, contador que zera, relatório, CLI, IPv6, virada de ano, tamanho do painel |
| `test_web_log_analyzer.py` | 23 | assinaturas, 22 payloads disfarçados, falsos positivos, login de formulário e de API, ferramentas |
| `test_agent.py` | 11 | linhas novas, linha incompleta, rotação, lotes, chave inválida, recusa de redirecionamento, sinal de vida, log zerado e apagado |
| `test_totp.py` | 7 | vetores oficiais do RFC 6238, reuso de código, códigos de recuperação |
| `test_webapp.py` | 25 | cadastro, 2FA, login, upload, API do agente, cabeçalhos de segurança |
| `test_security.py` | 37 | isolamento entre organizações, papéis, convites, sessões, ReDoS, segredo cifrado, migração do banco |
| `test_triage.py` | 23 | criação e agrupamento dos alertas, botnet num alerta só, fluxo de triagem, reabertura, filtros, permissões |
| `test_analysis_cache.py` | 5 | cache da análise, análise em segundo plano |
| `test_email.py` | 13 | nova senha por e-mail, convite, avisos, SMTP com STARTTLS |
| `test_qa_regressions.py` | 10 | um teste para cada defeito achado na rodada de QA |
| `test_log_types.py` | 18 | MySQL, MariaDB e PostgreSQL (formatos de data, IP no prefixo, rede interna), WordPress, journald com um `journalctl` falso (cursor, lotes, erros) |
| `test_db_apps.py` | 4 | aplicação de banco de dados de ponta a ponta e a migração que a permite sem perder dados |
| `test_watch.py` | 21 | arquivos críticos (UID 0, chave nova, ld.so.preload, arquivo sem permissão de leitura, conteúdo que nunca sai), iscas de credencial, endereço e arquivo, separação por organização |
| `test_response.py` | 21 | bloqueio (só IPs entram no firewall, proteções, agente recebe só a lista, automático, permissões), IP novo numa conta (aprende, mesma rede, invasão não ensina), resumo semanal (segunda 8h, uma vez por semana, sem detalhe privado) |
| `test_hardening.py` | 20 | Ed25519 (vetores da RFC 8032, contra a cryptography, entradas malformadas), atualização assinada (aceita só assinada e mais nova; recusa adulterada, de outra chave e rebaixamento), 2FA nas ações perigosas, aviso de login novo e "não fui eu", limite por chave, versão do agente |
| `test_leaks.py` | 9 | todas as rotas como anônimo e como outra organização, sem cache, token fora do endereço, avisos sem detalhe privado, e-mail mascarado no log, excluir a própria conta, limpeza de dados velhos |
| `test_incident.py` | 14 | veredito (provável, confirmada, sinais de cautela), fases e gráfico, passos do roteiro, invasão só fecha com revisão, relatório, invasões em andamento, prontidão, aviso de invasão confirmada |
| `test_detection.py` | 10 | brute force pela janela de tempo, o que o atacante faz depois de entrar, painel de uma botnet |
| `test_evidence.py` | 21 | selo de integridade contra cada tipo de adulteração, pacote de evidências, linha do tempo de um IP, bloqueio |
| `test_operations.py` | 17 | autoverificação de produção, backup cifrado (adulterado, cortado, chave errada), sinal externo, e-mail sem revelar contas |
| `test_ui.py` | 6 | no navegador: cadastro com 2FA, upload e painel, triagem que exige nota, resposta ao incidente (veredito, gráfico, passos, revisão, relatório, guia), evidências e tudo de um IP, avisos, telas no celular (roda com o Playwright instalado) |
| `test_privacy.py` | 7 | retenção com o selo fechando, exportação sem segredos, exclusão da organização |
| `test_notify.py` | 32 | avisos por e-mail e Telegram (cliente contra um servidor falso), gravidade mínima, resumo e intervalo, nova tentativa, agente parado e de volta, log apagado, permissões, cadastro só por convite, uma organização por cliente |

Alguns que contam a história do projeto:

- `test_order_matters`: um sucesso **antes** das falhas não é invasão.
- `test_legit_user_is_not_flagged_after_many_days`: a usuária que erra a senha não vira atacante num log longo.
- `test_other_org_gets_404_on_every_page`: o usuário X não acessa nada do usuário Y.
- `test_analyst_cannot_change_apps`: o analista SOC recebe 403 e nada muda no banco.
- `test_html_escapes_attacker_controlled_text`: um usuário chamado `</script><script>...` no log não executa código no painel.
- `test_resolved_alert_reopens_when_attack_returns`: o ciclo de vida da triagem.
- `test_agent_that_stops_raises_alert_and_notifies_when_back`: quem invade e desliga o agente não passa despercebido.

### Qualidade (QA)

Além dos testes, o projeto passou por uma rodada de QA:

| Verificação | Resultado |
|---|---|
| Cobertura dos testes (`coverage`, com ramos) | 91% |
| Análise estática (`ruff`) | nenhum erro |
| Segurança do código (`bandit`) | nenhum achado de gravidade alta; os avisos de SQL foram conferidos um a um (valores sempre como parâmetros) |
| Dependências (`pip-audit`) | nenhuma vulnerabilidade conhecida |
| Teste de carga | 8 agentes enviando ao mesmo tempo: ~160 mil linhas/s, zero erros; análise em segundo plano em dia em ~13 s |
| Painel com 200 mil linhas | 0,2 s para abrir (com cache), contra ~1,9 s antes |
| Avisos de ponta a ponta | servidor e agente reais: invasão, log zerado e agente de volta avisados em ~2 s; agente parado, no limite configurado |
| Produção de ponta a ponta | Docker + Caddy com HTTPS: conta com 2FA, agente por HTTPS e aviso entregue; `X-Forwarded-For` falso ignorado; backup, restauração e backup corrompido (recusado, site volta sozinho) testados |
| Serviço do agente | o systemd gerado passa no `systemd-analyze verify` |
| Testes de interface | acharam a página Equipe rolando para o lado no celular (um seletor de 464 px numa tela de 375): corrigido |
| Botnet de 60 mil IPs | a página do painel tinha 57 MB e a fila ganharia um alerta por IP: agora 4,6 MB e um alerta só |
| Testes exploratórios | 10 defeitos achados e corrigidos: 9 com teste automático em `test_qa_regressions.py` e 1 de interface conferido no navegador; mais um teste instável (dependia da virada dos 30 s do 2FA) corrigido |

### Logs de exemplo

Todos usam IPs reservados para documentação (RFC 5737), que não pertencem a ninguém.

<details>
<summary><code>sample_auth.log</code>: 4 cenários SSH</summary>

| IP | O que acontece | Resultado |
|---|---|---|
| 203.0.113.5 | Hydra: 12 senhas erradas e entra como `root` | **crítico** |
| 198.51.100.7 | bot em Go: varre a porta e tenta 7 contas | alto |
| 203.0.113.88 | Nmap: só varredura | médio |
| 192.0.2.10 | `maria` erra a senha duas vezes e entra | baixo, não é suspeito |

</details>

<details>
<summary><code>sample_access.log</code>: 6 cenários web</summary>

| IP | O que acontece | Resultado |
|---|---|---|
| 198.51.100.23 | Nikto acha o `.env` exposto | **crítico** |
| 203.0.113.50 | Hydra no `/wp-login.php`: 8 erros e entra | **crítico** |
| 203.0.113.9 | sqlmap com 10 payloads de SQL injection | alto |
| 203.0.113.200 | Log4Shell e Shellshock no user-agent | alto |
| 198.51.100.77 | Gobuster: 24 páginas inexistentes | médio |
| 192.0.2.44 | visitante normal | baixo |

</details>

<details>
<summary><code>sample_mysql.log</code> e <code>sample_postgres.log</code>: banco de dados</summary>

| Log | IP | O que acontece | Resultado |
|---|---|---|---|
| MySQL | 203.0.113.5 | 7 senhas erradas para `root` e entra | **crítico** |
| MySQL | 198.51.100.7 | testa `admin`, `test`, `mysql`, `backup` | médio |
| MySQL | 10.0.0.12 | a aplicação erra uma vez e entra (rede interna) | baixo |
| PostgreSQL | 203.0.113.88 | 6 senhas erradas para `postgres` e entra | **crítico** |
| PostgreSQL | 10.0.0.12 | a aplicação conectando | baixo |

</details>

---

## Estrutura do projeto

```
.github/workflows/        integração contínua: testes, análise estática, segurança e imagem Docker
log_analyzer.py           CLI e regras do SSH: parse_line → eventos → contagens → detecções → relatório
web_log_analyzer.py       regras do nginx/Apache: assinaturas, login, WordPress, ferramenta pelo user-agent
db_log_analyzer.py        regras do MySQL/MariaDB/PostgreSQL: senhas erradas, logins, rede interna
remediation.py            como corrigir cada tipo de ataque
dashboard.py              monta os dados do painel (SSH e web) e gera o HTML
dashboard_template.html   o painel: HTML, CSS e JS sem dependências
agent.py                  agente que envia o log para a aplicação web
webapp/
  __init__.py             cria a aplicação Flask e a configuração
  auth.py                 cadastro, 2FA, códigos de recuperação, sessões, conta
  team.py                 organizações, convites, papéis, registro de atividade
  monitor.py              aplicações, upload, API do agente, painel e relatório
  alerts.py               triagem: fila, status, responsável, notas e histórico
  notify.py               avisos por e-mail e Telegram, agente parado, log apagado
  telegram.py             envio pelo bot do Telegram (só biblioteca padrão)
  integrity.py            selo de integridade encadeado das linhas recebidas
  evidence.py             pacote de evidências, tudo de um IP, comandos de bloqueio
  incident.py             resposta a incidentes: veredito, fases do ataque, roteiro, revisão, relatório, guia
  watch.py                arquivos críticos vigiados pelo agente e iscas
  blocking.py             bloqueio pelo painel: lista de IPs por organização, proteções, automático
  logins.py               de onde cada conta costuma entrar; alerta de IP novo
  devices.py              aviso de login novo na sua conta e o link "não fui eu"
  agentlimit.py           limite de linhas e envios por chave do agente
  weekly.py               resumo semanal por e-mail e Telegram
  playbooks.py            roteiros de resposta por tipo de invasão (conter, investigar, erradicar, recuperar, aprender)
  privacy.py              retenção, exportação e exclusão dos dados da organização
  backup.py               backup cifrado: criar, conferir e restaurar
  checks.py               autoverificação da configuração de produção
  analysis.py             análise das linhas guardadas e sincronização dos alertas
  security.py             CSRF, CSP, limites de tentativa, sessões, permissões
  mailer.py               e-mail por SMTP: nova senha, convite, avisos
  crypto.py               cifra dos segredos no banco (2FA, token do Telegram)
  db.py                   esquema e migrações do SQLite
  totp.py                 2FA (RFC 6238) só com a biblioteca padrão
  templates/, static/     páginas
tests/                    399 testes (unittest)
sample_auth.log           log SSH de exemplo
sample_access.log         log nginx de exemplo
sample_mysql.log, sample_postgres.log  logs de banco de dados de exemplo
Dockerfile                imagem de produção: gunicorn, sem root
docker-compose.yml        o site atrás do Caddy, com HTTPS automático
deploy/                   Caddyfile, backup.sh, restaurar.sh e assinar_agente.py
agent.py.sig              assinatura Ed25519 do agent.py (atualização automática dos agentes)
.env.example              modelo da configuração de produção
DEPLOY.md                 guia para colocar no ar
```

**Decisões de projeto:**

- **O analisador não tem dependências.** Ele roda em qualquer servidor com Python, inclusive onde não dá para instalar pacotes; só a aplicação web usa Flask.
- **O banco evolui por migrações** (`PRAGMA user_version`). Um banco de versão antiga é atualizado sozinho, sem perder dados.
- **A análise vira um dicionário pronto para exibir**, e o template só desenha. A linha de comando e a aplicação usam o mesmo template.

---

## Colocar em produção

`flask run` é só para desenvolvimento. Para produção há uma imagem Docker pronta, com o **Caddy** na frente cuidando do HTTPS (certificado do Let's Encrypt, renovado sozinho):

```bash
cp .env.example .env && chmod 600 .env    # domínio, LA_SECRET_KEY e e-mail
docker compose up -d --build
```

O **[DEPLOY.md](DEPLOY.md)** tem o passo a passo:

- onde hospedar (VPS, PaaS ou o próprio computador);
- domínio e firewall;
- cadastro fechado, uma organização por cliente e o agente como serviço;
- avisos por e-mail e Telegram;
- backup diário (`deploy/backup.sh`) e restauração (`deploy/restaurar.sh`), testados.

O que a configuração de produção já faz:

| Camada | O que foi feito |
|---|---|
| HTTPS | Caddy com certificado automático; HTTP vira HTTPS; HSTS |
| Contêiner do site | gunicorn sem root, sistema de arquivos só leitura, sem capacidades extras, `no-new-privileges`, verificação de saúde em `/saude` |
| Rede | só o Caddy publica portas; o site não fica exposto direto |
| IP real | o site confia no `X-Forwarded-For` do Caddy, e o Caddy descarta o que o cliente manda nesse cabeçalho |
| Configuração obrigatória | sem `LA_DOMINIO` ou `LA_SECRET_KEY` no `.env`, o `docker compose` nem sobe; com eles, o site ainda confere HTTPS, tamanho da chave, debug e e-mails no log, e recusa subir inseguro |
| Cadastro | só a primeira conta se cadastra sozinha (`LA_ALLOW_SIGNUP=primeira`); depois, só por convite |
| Backup | `deploy/backup.sh`: cifrado, conferido e copiado para fora da VPS (pasta, scp ou rclone) |
| Se o próprio site cair | sinal a cada 5 min para o Healthchecks.io (`LA_PING_URL`), que avisa você se parar |

| Variável | Para quê |
|---|---|
| `LA_SECRET_KEY` | chave das sessões, dos códigos de recuperação e da cifra do 2FA e do token do Telegram; sem ela, uma é gerada em `instance/secret_key`. **Guarde-a**: sem ela ninguém entra |
| `LA_OLD_SECRET_KEYS` | chaves antigas, separadas por vírgula, para trocar a `LA_SECRET_KEY` sem derrubar ninguém: na inicialização tudo é recifrado com a nova |
| `LA_PUBLIC_URL` | endereço público (ex.: `https://logs.exemplo.com`), usado nos links dos e-mails e avisos e nos comandos de instalação do agente. **Obrigatório com SMTP** |
| `LA_SMTP_HOST`, `LA_SMTP_PORT`, `LA_SMTP_USER`, `LA_SMTP_PASSWORD`, `LA_SMTP_FROM` | envio de e-mail (587 com STARTTLS ou 465 com TLS) |
| `LA_MAIL_CONSOLE=1` | em desenvolvimento, mostra os e-mails no terminal em vez de enviar |
| `LA_DATABASE` | caminho do banco (padrão: `instance/log_analyzer.db`) |
| `LA_HTTPS=1` | cookie `Secure` e HSTS |
| `LA_BEHIND_PROXY=1` | confia no `X-Forwarded-For` do proxy (Caddy, nginx) para saber o IP real (necessário para o limite de tentativas) |
| `LA_ALLOW_SIGNUP` | `primeira` (padrão em produção): só a primeira conta sem convite; `0`: só por convite; `1`: aberto |
| `LA_PRODUCAO=1` | confere a configuração ao iniciar e recusa subir se estiver insegura (ligado no Docker) |
| `LA_PING_URL` | endereço do Healthchecks.io avisado a cada 5 min |
| `LA_BACKUP_DESTINO`, `LA_PING_URL_BACKUP` | só no `deploy/backup.sh`: para onde copiar o backup e quem avisar que ele rodou |
| `LA_FUSO` | fuso dos horários nos avisos (padrão: `America/Sao_Paulo`) |
| `LA_DOMINIO` | só no Docker: o domínio do site; o Caddy tira o certificado e o `LA_PUBLIC_URL` é montado a partir dele |

O GitHub Pages só hospeda os painéis estáticos. A aplicação web precisa de um servidor; o [DEPLOY.md](DEPLOY.md) compara as opções.

---

## Limitações resolvidas

| Limitação | Como foi resolvida |
|---|---|
| Payloads disfarçados passavam pela detecção | normalização antes da comparação e mais assinaturas (SSTI, `pg_sleep`, `extractvalue`, LFI com `php://`...), com 22 casos de evasão nos testes |
| O syslog clássico não tem ano: a virada de 31/12 para 01/01 gerava intervalos negativos | o ano é deduzido pela ordem do próprio log |
| A análise era refeita a cada abertura do painel | cache por versão dos logs e análise em segundo plano quando o agente envia linhas: de ~1,9 s para 0,2 s com 200 mil linhas |
| Não havia e-mail | SMTP para nova senha, convites e avisos de troca de senha |
| Um ataque à noite só era visto quando alguém abria a fila | avisos imediatos por e-mail e Telegram, em um resumo a cada 5 min no máximo |
| Um invasor podia desligar o agente ou apagar o log sem ninguém notar | sinal de vida do agente, detecção de log zerado ou apagado, e alertas de integridade com aviso |
| Cadastro aberto para qualquer pessoa na internet | só a primeira conta sem convite, e uma organização por cliente |
| Ninguém provava que o log não foi mexido | selo de integridade encadeado, conferência diária e pacote de evidências com hash |
| Backup sem cifra e sem conferência, só na VPS | backup cifrado e conferido, copiado para fora da VPS, com aviso se parar de rodar |
| Quem errava a senha uma vez por dia virava "brute force" numa semana de log | brute force pela janela de 1 hora, ou 4x o limite no total |
| Não se via o que o invasor fez depois de entrar | conta criada, sudo, senha trocada e root depois da invasão viram alerta crítico |
| Uma botnet de 60 mil IPs gerava uma página de 57 MB e milhares de alertas | painel com os 300 IPs mais graves (4,6 MB) e um alerta só para ataques não críticos de muitos IPs |
| Produção exigia montar nginx, certificado e serviço à mão | Docker com Caddy (HTTPS automático), backup e restauração testados |
| O segredo do 2FA ficava em texto no banco | cifrado com Fernet e chave derivada da chave do servidor, com troca de chave sem derrubar ninguém |
| Varreduras enchiam a fila com um alerta por IP | as de gravidade baixa viram um alerta só por aplicação, com a lista de IPs |
| Capacidade do SQLite desconhecida | medida: ~160 mil linhas/s com 8 agentes ao mesmo tempo, sem erros (modo WAL com `synchronous=NORMAL`) |

O que continua valendo saber:

- **Detecção por assinaturas** nunca pega tudo: um ataque realmente novo pode passar, e um texto inocente pode parecer ataque. A triagem existe para isso: o analista confirma ou marca como falso positivo.
- **O SQLite** aguenta bem dezenas de servidores; para centenas enviando ao mesmo tempo, o próximo passo é PostgreSQL.
- **Perder a `LA_SECRET_KEY` tranca todo mundo fora,** porque ela também decifra o 2FA. Faça backup dela junto com o banco.

---

## Próximos passos

- [ ] Passkeys (WebAuthn) como alternativa ao código de 6 dígitos
- [ ] Mais tipos de log: Windows (Event Log), firewall (ufw/iptables), e-mail (Postfix/Dovecot)
- [ ] Prazo de atendimento por gravidade (SLA) na fila de alertas
- [ ] Mandar só o resumo agregado (nunca o log cru) para um LLM explicar o incidente em português

---

## Aviso

Use apenas em logs seus ou de laboratório. As ferramentas de ataque citadas (Hydra, sqlmap, Nikto...) aparecem só como **assinaturas para reconhecer** nos logs; este projeto não ataca nada.
