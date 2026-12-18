"""
Roteiros de resposta a incidentes: o que fazer, na ordem, quando há uma invasão.

Seguem as fases do NIST SP 800-61 (guia de resposta a incidentes), em português simples:

    1. Conter      parar o estrago agora, sem destruir as pistas
    2. Investigar  entender o que o atacante fez e até onde chegou
    3. Erradicar   tirar o acesso dele e fechar a porta por onde entrou
    4. Recuperar   voltar a operar com segurança e vigiar de perto
    5. Aprender    registrar a causa e o que muda para não repetir

Cada passo tem uma chave (guardada quando alguém marca como feito), o texto e, quando
ajuda, comandos prontos ou um atalho para uma ação da aplicação:
    "evidencias"  baixar o pacote de evidências do alerta
    "ip"          ver tudo que o IP fez em todas as aplicações
    "bloquear"    comandos de bloqueio do IP (mais abaixo na página)
    "avisos"      configurar os avisos
"""

from __future__ import annotations

PHASES = [
    ("conter", "Conter", "Parar o estrago agora, sem destruir as pistas."),
    ("investigar", "Investigar", "Entender o que o atacante fez e até onde chegou."),
    ("erradicar", "Erradicar", "Tirar o acesso dele e fechar a porta por onde entrou."),
    ("recuperar", "Recuperar", "Voltar a operar com segurança e vigiar de perto."),
    ("aprender", "Aprender", "Registrar a causa e o que muda para não repetir."),
]


def step(key, text, commands=(), action=None, why=None):
    return {"key": key, "text": text, "commands": list(commands), "action": action, "why": why}


PRESERVE = step("preservar", "Baixe o pacote de evidências antes de mexer em qualquer coisa.",
                action="evidencias", why="Depois de limpar o servidor, as pistas somem. O pacote guarda as linhas, "
                                         "os selos de integridade e o histórico, com hash registrado.")
BLOCK = step("bloquear", "Bloqueie o IP do atacante no firewall do servidor.", action="bloquear",
             why="Ganha tempo, mas não resolve sozinho: o atacante pode voltar de outro IP.")
SEE_IP = step("ver_ip", "Veja tudo que esse IP fez, em todas as aplicações da organização.", action="ip",
              why="Atacantes costumam testar vários serviços: o site e o banco podem ter sido tocados também.")
WATCH = step("vigiar", "Vigie de perto por 2 semanas: deixe os avisos em \"Alto e crítico\".", action="avisos",
             why="Quem entrou uma vez costuma tentar voltar, às vezes por outro caminho.")
ROOT_CAUSE = step("causa", "Escreva a causa raiz e as lições na revisão, no fim desta página.",
                  why="Sem saber por onde entrou, a porta continua aberta.")
LGPD = step("lgpd", "Se havia dados pessoais, avalie a comunicação à ANPD e às pessoas afetadas.",
            why="A LGPD exige comunicar incidentes com risco relevante aos titulares; a Resolução CD/ANPD "
                "nº 15/2024 dá 3 dias úteis a partir de quando se soube.")

PLAYBOOKS = {
    "acesso_servidor": {
        "title": "Invasão de servidor (SSH)",
        "phases": {
            "conter": [
                PRESERVE,
                step("sessoes", "Veja quem está conectado agora e derrube as sessões do atacante.",
                     ["who -a                              # sessões abertas", "sudo ss -tnp state established",
                      "sudo pkill -KILL -u CONTA_INVADIDA    # derruba todas as sessões da conta"]),
                BLOCK,
                step("isolar", "Se ele pode estar dentro, isole o servidor da rede. Não desligue: a memória tem pistas.",
                     ["sudo ufw default deny incoming && sudo ufw allow from SEU_IP to any port 22 && sudo ufw enable"]),
            ],
            "investigar": [
                SEE_IP,
                step("mudancas", "Liste o que mudou: contas, sudo, chaves SSH, tarefas e serviços.",
                     ["awk -F: '$3 == 0 || $3 >= 1000' /etc/passwd", "getent group sudo wheel admin",
                      "sudo find / -name authorized_keys -mtime -30 2>/dev/null",
                      "sudo ls -la /etc/cron.* /var/spool/cron/crontabs", "sudo systemctl list-units --type=service --state=running"]),
                step("comandos", "Veja os comandos que a conta invadida rodou.",
                     ["sudo cat /root/.bash_history /home/*/.bash_history",
                      "sudo journalctl _COMM=sudo --since '1 day ago'"]),
                step("outros", "Confira se a mesma senha dava acesso a outros servidores ou serviços."),
            ],
            "erradicar": [
                step("senhas", "Troque a senha da conta invadida e de todas que usavam a mesma senha."),
                step("remover", "Remova contas criadas, chaves SSH desconhecidas, tarefas e serviços novos.",
                     ["sudo userdel -r CONTA_CRIADA", "sudo nano /root/.ssh/authorized_keys"]),
                step("so_chave", "Desligue o login por senha no SSH: só chave.",
                     ["sudo sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config",
                      "sudo systemctl reload ssh"]),
                step("fail2ban", "Instale o fail2ban para bloquear brute force sozinho.",
                     ["sudo apt install fail2ban && sudo systemctl enable --now fail2ban"]),
            ],
            "recuperar": [
                step("reinstalar", "Se não dá para confiar no que encontrou, reinstale o servidor e restaure os "
                                   "dados de um backup anterior à invasão."),
                WATCH,
            ],
            "aprender": [ROOT_CAUSE, LGPD],
        },
    },
    "webshell": {
        "title": "Webshell no site",
        "phases": {
            "conter": [
                PRESERVE,
                step("guardar", "Copie o arquivo da webshell para investigar e tire-o do site.",
                     ["sudo cp ARQUIVO.php /root/evidencia-webshell.txt && sudo rm ARQUIVO.php"]),
                BLOCK,
                step("manutencao", "Se houver mais de um arquivo suspeito, ponha o site em manutenção."),
            ],
            "investigar": [
                SEE_IP,
                step("outros_php", "Procure outros .php na pasta de uploads e arquivos do site alterados.",
                     ["find wp-content/uploads -name '*.php*' -o -name '*.phtml' -o -name '*.phar'",
                      "wp core verify-checksums && wp plugin verify-checksums --all",
                      "find . -name '*.php' -mtime -7 -ls"]),
                step("porta", "Descubra por onde o arquivo entrou: plugin vulnerável, formulário de upload, senha do painel."),
            ],
            "erradicar": [
                step("atualizar", "Atualize WordPress, plugins e temas; apague o que não usa.",
                     ["wp core update && wp plugin update --all && wp theme update --all"]),
                step("senhas", "Troque as senhas do painel, do banco de dados e do FTP/SSH."),
                step("sem_php", "Proíba PHP na pasta de uploads.",
                     ["location ~* /(?:uploads|files)/.*\\.(?:php\\d?|phtml|phar)$ { deny all; }"]),
            ],
            "recuperar": [
                step("restaurar", "Se os arquivos do site foram alterados, restaure de um backup limpo."),
                WATCH,
            ],
            "aprender": [ROOT_CAUSE, LGPD],
        },
    },
    "vazamento": {
        "title": "Arquivo sensível vazado",
        "phases": {
            "conter": [
                PRESERVE,
                step("tirar", "Tire o arquivo do ar agora (apague ou bloqueie no servidor web).",
                     ["location ~ /\\. { deny all; }        # nginx: arquivos que começam com ponto"]),
                BLOCK,
            ],
            "investigar": [
                SEE_IP,
                step("conteudo", "Liste o que havia no arquivo: senhas, chaves de API, dados de clientes."),
            ],
            "erradicar": [
                step("trocar", "Troque TODAS as senhas e chaves que estavam no arquivo, inclusive as de serviços externos.",
                     why="Elas já estão com o atacante: apagar o arquivo não as protege mais."),
                step("revisar_acessos", "Confira os acessos feitos com essas credenciais desde o vazamento."),
            ],
            "recuperar": [WATCH],
            "aprender": [ROOT_CAUSE, LGPD],
        },
    },
    "acesso_site": {
        "title": "Invasão de conta no site",
        "phases": {
            "conter": [PRESERVE, BLOCK,
                       step("sessoes", "Encerre as sessões da conta e troque a senha dela.")],
            "investigar": [SEE_IP,
                           step("acoes", "Veja o que a conta fez no painel: posts, usuários, plugins, configurações.")],
            "erradicar": [
                step("2fa", "Ative 2FA para todas as contas de administrador do site."),
                step("limite", "Limite as tentativas de login (fail2ban, plugin de limite ou WAF)."),
                step("remover", "Remova usuários, plugins ou arquivos que o atacante criou."),
            ],
            "recuperar": [WATCH],
            "aprender": [ROOT_CAUSE, LGPD],
        },
    },
    "acesso_banco": {
        "title": "Invasão do banco de dados",
        "phases": {
            "conter": [
                PRESERVE,
                step("senha", "Troque a senha da conta invadida agora e derrube as conexões dela.",
                     ["ALTER USER 'conta'@'%' IDENTIFIED BY 'senha-nova-longa';  -- MySQL",
                      "ALTER ROLE conta WITH PASSWORD 'senha-nova-longa';          -- PostgreSQL",
                      "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'conta';"]),
                BLOCK,
                step("fechar", "Feche a porta do banco para a internet.",
                     ["sudo ufw deny 3306/tcp && sudo ufw deny 5432/tcp"]),
            ],
            "investigar": [
                SEE_IP,
                step("o_que", "Veja o que foi lido ou alterado: tabelas, contas novas, dumps.",
                     ["SELECT user, host FROM mysql.user;", "SELECT rolname, rolsuper FROM pg_roles;"]),
            ],
            "erradicar": [
                step("privilegios", "Tire privilégios que a aplicação não precisa e apague contas criadas."),
                step("so_interna", "Deixe o banco escutando só na rede interna (bind-address / listen_addresses)."),
            ],
            "recuperar": [
                step("dados", "Se houve alteração de dados, restaure de um backup anterior à invasão."),
                WATCH,
            ],
            "aprender": [ROOT_CAUSE, LGPD],
        },
    },
    "adulteracao": {
        "title": "Log adulterado",
        "phases": {
            "conter": [PRESERVE,
                       step("backup_agora", "Faça um backup agora, para guardar o estado atual.",
                            ["sh deploy/backup.sh"])],
            "investigar": [
                step("acesso_servidor_la", "Veja quem acessou o servidor do Log Analyzer (SSH, painel da hospedagem).",
                     ["last -i | head -20"]),
                step("comparar", "Compare as linhas com o backup cifrado mais recente para ver o que mudou."),
            ],
            "erradicar": [step("senhas", "Troque as senhas de acesso ao servidor do Log Analyzer e a LA_SECRET_KEY "
                                         "(com a antiga em LA_OLD_SECRET_KEYS).")],
            "recuperar": [WATCH],
            "aprender": [ROOT_CAUSE],
        },
    },
    "isca": {
        "title": "Isca acionada",
        "phases": {
            "conter": [PRESERVE, BLOCK],
            "investigar": [
                SEE_IP,
                step("como_leu", "Descubra como a isca foi encontrada: quem tem acesso ao servidor, backup exposto, "
                                 "falha no site, arquivo esquecido num repositório.",
                     ["last -i | head -20", "sudo ls -la --time-style=full-iso CAMINHO_DA_ISCA"]),
                step("vizinhos", "Veja o que mais estava perto da isca: os mesmos olhos viram as senhas de verdade."),
            ],
            "erradicar": [
                step("trocar_reais", "Troque as senhas e chaves reais que estavam no mesmo servidor ou pasta."),
                step("nova_isca", "Depois de limpar, crie uma isca nova: a antiga já foi descoberta."),
            ],
            "recuperar": [WATCH],
            "aprender": [ROOT_CAUSE, LGPD],
        },
    },
    "geral": {
        "title": "Incidente",
        "phases": {
            "conter": [PRESERVE, BLOCK],
            "investigar": [SEE_IP],
            "erradicar": [step("corrigir", "Siga os passos de \"Como corrigir\" do alerta.")],
            "recuperar": [WATCH],
            "aprender": [ROOT_CAUSE],
        },
    },
}

FOR_TYPE = {
    "ssh_compromise": "acesso_servidor",
    "ssh_persistence": "acesso_servidor",
    "web_webshell": "webshell",
    "web_sensitive_exposed": "vazamento",
    "web_login_compromise": "acesso_site",
    "db_compromise": "acesso_banco",
    "log_tampered": "adulteracao",
    "file_critical": "acesso_servidor",
    "canary_credential": "isca",
    "canary_file": "isca",
    "canary_url": "isca",
}


def for_alert(alert_type: str) -> tuple[str, dict]:
    name = FOR_TYPE.get(alert_type, "geral")
    return name, PLAYBOOKS[name]


def steps(playbook: dict) -> list[dict]:
    return [s for key, _, _ in PHASES for s in playbook["phases"].get(key, [])]
