# Colocar no ar

Guia para hospedar o Log Analyzer e monitorar servidores de outras pessoas (amigos, clientes) de um jeito separado, verificado e com o mínimo de risco.

**Resumo:** uma VPS pequena só para o Log Analyzer, com Docker. O Caddy cuida do HTTPS sozinho. Cada amigo fica numa organização própria. Os avisos chegam por e-mail e Telegram.

---

## Onde hospedar

| Opção | Custo | Serve? |
|---|---|---|
| **VPS** (Hetzner, DigitalOcean, Vultr, AWS Lightsail, Oracle Cloud...) | a partir de ~US$ 5/mês; 1 vCPU e 1 GB de RAM bastam para dezenas de servidores | **Recomendado.** Controle total, endereço fixo, ligada 24 h. É o que este guia usa. |
| PaaS (Render, Railway, Fly.io) | varia | Funciona com disco persistente para o banco. Planos grátis "dormem": os agentes falham e cada soneca vira um alerta de *agente parado*. |
| Seu computador | grátis | Só para testar. Precisa ficar ligado o tempo todo e exposto à internet; se desligar, todos os agentes viram *agente parado*. |

**Por que uma máquina separada:** se o servidor de um amigo for invadido, o invasor pode apagar os logs de lá, mas o que o agente já enviou fica guardado aqui, e apagar o log ainda gera o alerta *Log apagado ou zerado*. Com a chave do agente só dá para **enviar** linhas, nunca ler.

---

## Passo a passo (VPS com Ubuntu)

### 1. Domínio

Crie um registro **A** no DNS apontando um nome (ex.: `logs.seudominio.com.br`) para o IP da VPS. Sem domínio próprio, um subdomínio grátis (DuckDNS, por exemplo) serve.

### 2. Proteger a VPS

```bash
sudo apt update && sudo apt upgrade -y
sudo ufw allow OpenSSH
sudo ufw allow 80,443/tcp
sudo ufw enable
```

Entre por chave SSH e desligue o login por senha (`PasswordAuthentication no` em `/etc/ssh/sshd_config`). Depois de tudo no ar, **monitore a própria VPS** com o Log Analyzer: crie uma aplicação SSH para ela.

### 3. Instalar o Docker

Siga o [guia oficial do Docker para Ubuntu](https://docs.docker.com/engine/install/ubuntu/). Confira com `docker compose version`.

### 4. Baixar e configurar

```bash
git clone https://github.com/AurelioAlmeidaB/log-analyzer.git
cd log-analyzer
cp .env.example .env
chmod 600 .env
python3 -c "import secrets; print(secrets.token_hex(32))"   # cole o resultado em LA_SECRET_KEY
nano .env                                                    # domínio, chave e e-mail
docker compose up -d --build
```

Em um ou dois minutos o site abre em `https://logs.seudominio.com.br`, com certificado válido. `docker compose ps` deve mostrar o `app` como `healthy`.

**Guarde o `.env` fora do servidor** (num gerenciador de senhas, por exemplo). A `LA_SECRET_KEY` cifra o 2FA de todo mundo: perdê-la tranca todos para fora.

### 5. Sua conta e o cadastro fechado

1. Abra o site, crie sua conta e ligue o 2FA.
2. No `.env`, mude para `LA_ALLOW_SIGNUP=0` e rode `docker compose up -d`.

A partir daí ninguém se cadastra sozinho. Só quem recebe um convite cria conta, e só com o e-mail convidado.

### 6. Um amigo por organização

Para cada amigo:

1. **Conta → Criar organização** (ex.: *Loja do João*). Aplicações, alertas, equipe e avisos de uma organização não aparecem para outra; quem não é membro recebe 404.
2. **Nova aplicação:** *Servidor Linux* para o `auth.log`, *Site ou API* para o log do nginx/Apache. Copie a chave.
3. **Instalar o agente** no servidor dele: na página da aplicação, abra *Instalar como serviço* e copie os comandos. O agente:
   - roda sem ser root e só com leitura dos logs;
   - volta sozinho quando o servidor reinicia;
   - dá sinal de vida a cada minuto;
   - avisa se o log for zerado ou apagado.
4. **Equipe → Convidar** o amigo:
   - *Administrador:* ele controla tudo;
   - *Analista SOC:* ele só vê e faz a triagem.
5. **Avisos:** escolha a gravidade, ligue o Telegram e clique em **Enviar teste**.

---

## Avisos: e-mail e Telegram

**E-mail** (no `.env`): com Gmail, ative a verificação em duas etapas da conta Google, crie uma [senha de app](https://myaccount.google.com/apppasswords) e use:

```
LA_SMTP_HOST=smtp.gmail.com
LA_SMTP_PORT=587
LA_SMTP_USER=seu@gmail.com
LA_SMTP_PASSWORD=a-senha-de-app
```

Cada membro escolhe na página **Avisos** se recebe por e-mail.

**Telegram** (na página Avisos, por organização):

1. Fale com **@BotFather**, mande `/newbot` e copie o token.
2. Cole o token na página.
3. Mande `/start` para o bot, ou adicione-o ao grupo da equipe.
4. Clique em **Encontrar conversa** e depois em **Enviar teste**.

**O que gera aviso:**

| Evento | Padrão |
|---|---|
| Ataque detectado no que o agente envia | só **crítico**: login depois de brute force, arquivo sensível exposto. Dá para baixar até "tudo". |
| Agente sem sinal | depois de 30 min (10 min a 3 h, ou desligado). Avisa também quando volta. |
| Log zerado ou apagado no servidor | sempre |

Vários alertas juntos viram **uma** mensagem, no máximo a cada 5 minutos. Se a entrega falhar, o envio é tentado de novo e a falha aparece em destaque na página Avisos. Marcar um alerta como **falso positivo** faz ele parar de avisar.

---

## Backup

```bash
sh deploy/backup.sh                                    # cria backups/log-analyzer-AAAA-MM-DD-HHMM.db
sh deploy/restaurar.sh backups/log-analyzer-....db      # pede confirmação antes de trocar os dados
```

- O backup é feito com o site no ar, fica só para o dono do arquivo (`600`), e os de mais de 14 dias são apagados.
- **Todo dia às 3 h:** `crontab -e` e adicione `0 3 * * * cd /caminho/log-analyzer && sh deploy/backup.sh`.
- **Copie os backups para fora da VPS** (outro computador, um bucket), junto com o `.env`. Sem a `LA_SECRET_KEY`, um backup não serve para entrar.

---

## Atualizar

```bash
git pull
sh deploy/backup.sh
docker compose up -d --build
```

O banco é atualizado sozinho na inicialização (migrações numeradas), sem perder dados.

---

## O que está protegido

| Risco | Proteção |
|---|---|
| Um amigo ver os dados de outro | uma organização por amigo; toda consulta confere a participação; quem não é membro recebe 404 |
| Alguém de fora criar conta | cadastro fechado (`LA_ALLOW_SIGNUP=0`): só por convite, com o e-mail convidado |
| Senha roubada | 2FA obrigatório; limite de tentativas; sessões que expiram e podem ser encerradas |
| Invasor apagar os rastros no servidor do amigo | as linhas já enviadas ficam aqui; log zerado ou apagado gera alerta e aviso |
| Invasor desligar o agente | sem sinal por 30 min vira alerta e aviso |
| Ninguém perceber um ataque à noite | aviso por e-mail e Telegram em segundos |
| Chave do agente vazar | ela só envia linhas, não lê nada (mas permitiria mandar linhas falsas): gere outra na página da aplicação |
| Tráfego interceptado | HTTPS com certificado renovado sozinho; HSTS; o agente recusa redirecionamentos |
| Contêiner comprometido | sem root, sistema de arquivos só leitura, sem capacidades extras; só o Caddy fica exposto |
| Perder tudo | backup diário com `deploy/backup.sh`, guardado fora da VPS |

**Dados pessoais:** logs têm IPs e nomes de usuário. Combine com cada amigo o que será monitorado. Cada aplicação guarda só as 200 mil linhas mais recentes, e **Apagar as linhas recebidas** limpa tudo na hora.

---

## Se algo der errado

| Sintoma | O que fazer |
|---|---|
| O site não abre ou o certificado falha | o DNS precisa apontar para a VPS e as portas 80 e 443 precisam estar abertas; veja `docker compose logs caddy` |
| Erro 502 | o `app` não subiu ou está reiniciando: `docker compose ps` e `docker compose logs app` |
| Os avisos não chegam | página **Avisos → Entregas recentes** mostra o motivo; teste com **Enviar teste** |
| Agente com "Chave inválida" | a chave foi trocada: gere uma nova e atualize `/etc/log-analyzer-agent-N.env` no servidor; o serviço tenta de novo sozinho a cada 10 s |
| Agente parado | no servidor: `systemctl status 'log-analyzer-agent-*'` e `journalctl -u 'log-analyzer-agent-*'` |
