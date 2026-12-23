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

Ao iniciar, o site **confere a própria configuração** (`LA_PRODUCAO=1`, ligado no `docker-compose.yml`). Se algo deixaria o site inseguro, ele não sobe e `docker compose logs app` lista o que falta:

- `LA_SECRET_KEY` curta ou ausente;
- HTTPS desligado;
- `LA_PUBLIC_URL` sem `https://`;
- e-mails escritos no log (`LA_MAIL_CONSOLE`);
- modo debug.

O que só reduz a proteção vira aviso no log: cadastro aberto, sem e-mail, sem `LA_PING_URL`.

### 5. Sua conta

Abra o site, crie sua conta e ligue o 2FA. Com o padrão `LA_ALLOW_SIGNUP=primeira`, **só a primeira conta se cadastra sozinha**. Depois disso, só quem recebe um convite cria conta, e só com o e-mail convidado. Não há nada para lembrar de fechar.

### 6. Quem avisa se o próprio Log Analyzer cair

O Log Analyzer avisa sobre os servidores dos outros, mas não tem como avisar que ele mesmo caiu. Para isso:

1. Crie uma conta grátis no [Healthchecks.io](https://healthchecks.io).
2. Crie um *check* com período de 5 minutos e cole o endereço de ping em `LA_PING_URL` no `.env`.
3. Rode `docker compose up -d`.

O site avisa o Healthchecks a cada 5 minutos, depois de conferir o banco e os avisos. Se o sinal parar (VPS fora do ar, processo travado), o Healthchecks avisa você por e-mail ou Telegram.

### 7. Um amigo por organização

Para cada amigo:

1. **Conta → Criar organização** (ex.: *Loja do João*). Aplicações, alertas, equipe e avisos de uma organização não aparecem para outra; quem não é membro recebe 404.
2. **Nova aplicação:** copie a chave depois de criar. O tipo depende do log:
   - *Servidor Linux* para o `auth.log`, ou o journald em distribuições sem ele (Fedora, Arch, RHEL);
   - *Site ou API* para o log do nginx/Apache, com as detecções de WordPress;
   - *Banco de dados* para o log do MySQL, MariaDB ou PostgreSQL. No PostgreSQL, ligue `log_connections = on`.
3. **Instalar o agente** no servidor dele: na página da aplicação, abra *Instalar como serviço* e copie os comandos. O comando pede a chave, que colada assim não fica no histórico do terminal. O agente:
   - roda sem ser root e só com leitura dos logs (e dos arquivos críticos, com `--vigiar`);
   - volta sozinho quando o servidor reinicia;
   - dá sinal de vida a cada minuto;
   - avisa se o log for zerado ou apagado;
   - avisa se mudarem contas, sudo, chaves SSH, cron, serviços ou o `ld.so.preload`.
4. **Se quiser bloquear pelo painel**, use o serviço "com bloqueio pelo painel" (precisa do pacote `nftables`). Teste: bloqueie um IP qualquer em *Bloqueios* e confira com `sudo nft list table inet log_analyzer`.
5. **Crie uma credencial isca** (página *Iscas*) e deixe o arquivo dela no servidor do amigo. Se alguém tentar usá-la, é invasão com certeza.
6. **Equipe → Convidar** o amigo:
   - *Administrador:* ele controla tudo;
   - *Analista SOC:* ele só vê e faz a triagem.
7. **Avisos:** escolha a gravidade, ligue o Telegram e clique em **Enviar teste**. O resumo semanal já vem ligado.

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
sh deploy/backup.sh                                       # cria, confere e copia para fora da VPS
sh deploy/restaurar.sh backups/log-analyzer-....labk       # confere o backup e pede confirmação
```

**O que o `backup.sh` faz:**

1. Tira um retrato consistente do banco, com o site no ar.
2. **Cifra o retrato** com a `LA_SECRET_KEY`. O formato é AES-256-GCM em blocos numerados, e alterar, cortar ou trocar blocos de lugar é percebido.
3. **Decifra de novo e confere** o banco (`integrity_check` e contagens) antes de dar o backup como feito.
4. **Copia para fora da VPS**, conforme `LA_BACKUP_DESTINO` no `.env`:
   - uma pasta ou disco montado (`/mnt/disco/backups`);
   - outro computador (`usuario@maquina:/backups`, por scp com chave SSH);
   - um bucket (`rclone:remoto:pasta`, com o [rclone](https://rclone.org) configurado).
5. Avisa o `LA_PING_URL_BACKUP` (outro check do Healthchecks.io). Se o backup parar de rodar, você fica sabendo.
6. Apaga os backups locais de mais de 14 dias.

**Por que dá para guardar em qualquer lugar:** o backup cifrado não mostra nada para quem o pega.

**Por que guardar o `.env` em outro lugar:** com a `LA_SECRET_KEY` o backup é lido e o 2FA funciona. Ponha o `.env` num gerenciador de senhas, não junto com os backups.

**A restauração** decifra e confere o backup inteiro antes de mexer em qualquer coisa. Um arquivo alterado ou incompleto é recusado sem mudar nada, e o site volta sozinho mesmo se algo falhar.

**Todo dia às 3 h:** `crontab -e` e adicione `0 3 * * * cd /caminho/log-analyzer && sh deploy/backup.sh`.

---

## A chave de assinatura do agente

A atualização automática dos agentes só aceita um `agent.py` assinado com a sua chave privada Ed25519. Ela fica em `~/.config/log-analyzer/assinatura-agente.pem`, no computador de quem publica, e **nunca no servidor nem no repositório**.

- **Guarde uma cópia** num gerenciador de senhas. Sem ela, nenhuma versão nova chega aos agentes já instalados, que teriam de ser reinstalados com uma chave nova.
- **Se ela vazar**, gere outra (`python deploy/assinar_agente.py --gerar-chave` com outro caminho em `LA_CHAVE_ASSINATURA`). Depois publique uma versão nova do agente com a chave nova embutida, assinada ainda com a antiga.
- **Para publicar uma versão do agente:**
  1. aumente `AGENT_VERSION`;
  2. rode `python deploy/assinar_agente.py`;
  3. faça o commit do `agent.py` e do `agent.py.sig`.

  Os servidores pegam a versão nova em até 1 dia (ou na hora, com `sudo systemctl start log-analyzer-atualizador`).

## Atualizar

```bash
git pull
sh deploy/backup.sh
docker compose up -d --build
```

O banco é atualizado sozinho na inicialização (migrações numeradas), sem perder dados.

---

## Se um amigo for atacado

1. **O aviso chega** por e-mail ou Telegram. Se houver prova de que o atacante agiu lá dentro, o assunto começa com *INVASÃO CONFIRMADA*. O link leva direto à **resposta ao incidente**.
2. **Leia o veredito:** confirmada, provável ou só tentativa, com os sinais a favor e os que pedem cautela (IP interno, ritmo humano).
3. **Veja como o ataque aconteceu:** as fases (reconhecimento, tentativas, acesso, depois de entrar) com as linhas do log, e o gráfico das tentativas no tempo.
4. **Siga o roteiro**, marcando cada passo (fica registrado quem fez e quando):
   - **conter:** guardar as evidências primeiro, bloquear o IP, derrubar sessões;
   - **investigar:** tudo do IP, contas, chaves, cron;
   - **erradicar:** senhas, contas criadas, SSH só com chave;
   - **recuperar:** backup limpo, vigiar de perto;
   - **aprender.**
5. **Escreva a revisão:** a causa raiz, as lições e se houve dados pessoais expostos. Sem ela, a invasão não pode ser marcada como resolvida.
6. **Entregue o relatório** (botão *Relatório*, imprime ou salva em PDF) ao dono do servidor.

O **Guia**, no menu, mostra o que a organização ainda precisa deixar pronto antes do próximo ataque.

Na página da aplicação, **Conferir agora** confere o selo de integridade das linhas guardadas.

---

## O que está protegido

| Risco | Proteção |
|---|---|
| Um amigo ver os dados de outro | uma organização por amigo; toda consulta confere a participação; quem não é membro recebe 404 |
| Alguém de fora criar conta | só a primeira conta se cadastra sozinha; depois, só por convite, com o e-mail convidado |
| Senha roubada | 2FA obrigatório; limite de tentativas; sessões que expiram e podem ser encerradas |
| Invasor apagar os rastros no servidor do amigo | as linhas já enviadas ficam aqui; log zerado ou apagado gera alerta e aviso |
| Invasor desligar o agente | sem sinal por 30 min vira alerta e aviso |
| Ninguém perceber um ataque à noite | aviso por e-mail e Telegram em segundos |
| Chave do agente vazar | ela só envia linhas, não lê nada (mas permitiria mandar linhas falsas): gere outra na página da aplicação |
| Tráfego interceptado | HTTPS com certificado renovado sozinho; HSTS; o agente recusa redirecionamentos |
| Contêiner comprometido | sem root, sistema de arquivos só leitura, sem capacidades extras; só o Caddy fica exposto |
| Perder tudo | backup diário cifrado e conferido, copiado para fora da VPS |
| Invasor deixar uma porta de volta | arquivos críticos vigiados a cada 5 min: conta com UID 0, chave nova do root e ld.so.preload são alerta crítico |
| Invasor procurando senhas | credencial isca e arquivo isca: qualquer uso é invasão confirmada |
| Cookie de sessão roubado | apagar dados, trocar chave, calar ou desviar avisos e criar administrador pedem o código do 2FA de novo |
| Alguém entrar na sua conta | e-mail de login novo com o link "não fui eu", que derruba todas as sessões |
| Chave do agente vazar e inundar o sistema | limite de linhas e envios por chave; o excesso vira alerta |
| Agente falso enviado aos servidores | atualização só aceita versão assinada com a sua chave privada (fora do servidor) e mais nova |
| Vazar dados de alguém | tokens fora dos endereços e dos logs, nada em cache, avisos sem detalhe privado, dados velhos apagados sozinhos, exclusão da própria conta; um teste tenta todas as rotas como anônimo e como outra organização |
| Alguém mexer no log guardado | selo de integridade encadeado em cada linha, conferido todo dia; se quebrar, alerta crítico |
| O próprio Log Analyzer cair | sinal a cada 5 min para o Healthchecks.io, que avisa se parar; outro sinal para o backup |
| Subir com configuração insegura | o site confere a configuração ao iniciar e recusa subir |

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
