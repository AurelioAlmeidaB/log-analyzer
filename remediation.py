"""
remediation.py - o que fazer para corrigir cada tipo de ataque detectado.

Cada entrada tem: título, severidade, por que importa, passos e, quando
ajuda, comandos/configuração prontos para copiar. O dashboard mostra só as
entradas dos ataques que aparecem no log analisado.
"""

SEVERITY_ORDER = {"critico": 0, "alto": 1, "medio": 2, "baixo": 3}

REMEDIATION = {
    # --- SSH ---------------------------------------------------------------------
    "ssh_compromise": {
        "title": "Login aceito depois de brute force",
        "severity": "critico",
        "why": "A senha foi descoberta: trate como invasão até provar o contrário.",
        "steps": [
            "Isole o servidor da rede (ou bloqueie o IP no firewall) antes de investigar.",
            "Troque a senha da conta atacada e remova chaves desconhecidas de ~/.ssh/authorized_keys.",
            "Veja o que foi feito: comandos, usuários novos, cron, processos e conexões abertas.",
            "Se não der para confiar no que encontrou, reinstale a partir de um backup limpo.",
            "Depois aplique as correções de brute force abaixo para não acontecer de novo.",
        ],
        "commands": [
            "last -i | head -20                # quem entrou e de onde",
            "sudo cat /root/.bash_history     # comandos do root",
            "sudo crontab -l; ls /etc/cron.*  # tarefas agendadas novas",
            "sudo ss -tunap                   # conexões abertas agora",
            "awk -F: '$3 >= 1000' /etc/passwd # contas de usuário",
        ],
    },
    "ssh_persistence": {
        "title": "Atacante mexeu em contas depois de entrar",
        "severity": "critico",
        "why": ("Depois da invasão vieram conta criada, acesso de administrador, senha trocada ou root: é como o "
                "atacante garante que volta mesmo depois de você trocar a senha (MITRE T1136, T1098, T1548)."),
        "steps": [
            "Trate o servidor como comprometido: isole da rede antes de mexer.",
            "Remova as contas criadas e tire do grupo sudo quem não deveria estar lá.",
            "Troque as senhas e apague chaves desconhecidas em ~/.ssh/authorized_keys de todas as contas.",
            "Procure outras portas de volta: cron, serviços novos, binários alterados.",
            "Se não der para confiar no que encontrou, reinstale a partir de um backup limpo.",
        ],
        "commands": [
            "awk -F: '$3 >= 1000 || $3 == 0' /etc/passwd     # contas de gente e root",
            "getent group sudo wheel admin                     # quem pode virar root",
            "sudo userdel -r CONTA_CRIADA                      # remove a conta e a pasta",
            "sudo find / -name authorized_keys -newer /etc/hostname 2>/dev/null",
            "sudo systemctl list-unit-files --state=enabled | head -50",
        ],
    },
    "ssh_account_change": {
        "title": "Conta criada ou com acesso de administrador",
        "severity": "medio",
        "why": "Uma conta foi criada ou entrou no grupo sudo. Pode ser trabalho normal; confirme quem fez.",
        "steps": [
            "Pergunte à equipe se alguém criou a conta ou deu o acesso.",
            "Se ninguém fez, trate como invasão: veja quem entrou no servidor nesse horário.",
            "Feito por alguém da equipe, marque como falso positivo com uma nota de quem fez.",
        ],
        "commands": [
            "getent group sudo wheel admin",
            "last -i | head -20",
        ],
    },
    "ssh_bruteforce": {
        "title": "Brute force no SSH",
        "severity": "alto",
        "why": "Alguém está tentando adivinhar senhas; basta uma senha fraca para entrar.",
        "steps": [
            "Use só chaves SSH e desative o login por senha.",
            "Proíba o login direto como root.",
            "Instale o fail2ban para bloquear IPs depois de algumas falhas.",
            "Se possível, libere a porta 22 só para a sua rede ou VPN.",
        ],
        "commands": [
            "# /etc/ssh/sshd_config",
            "PasswordAuthentication no",
            "PermitRootLogin no",
            "MaxAuthTries 3",
            "sudo systemctl reload ssh",
            "sudo apt install fail2ban         # a jail do sshd já vem ativa no Ubuntu",
            "sudo ufw allow from 192.168.0.0/24 to any port 22",
        ],
    },
    "ssh_spraying": {
        "title": "Várias contas testadas (lista de usuários)",
        "severity": "medio",
        "why": "Contas que nem existem mostram uma lista pronta: o atacante procura qualquer conta fraca.",
        "steps": [
            "Restrinja quem pode entrar por SSH com AllowUsers ou AllowGroups.",
            "Não use nomes óbvios (admin, test, guest, oracle) para contas reais.",
            "O fail2ban também bloqueia esse padrão.",
        ],
        "commands": [
            "# /etc/ssh/sshd_config",
            "AllowUsers maria deploy",
        ],
    },
    "ssh_scan": {
        "title": "Varredura da porta SSH",
        "severity": "baixo",
        "why": "Robôs varrem a internet o tempo todo; é reconhecimento, não invasão.",
        "steps": [
            "Mantenha o OpenSSH atualizado.",
            "Esconda o SSH atrás de uma VPN ou libere só IPs conhecidos.",
            "Trocar a porta 22 reduz o ruído no log, mas não é proteção de verdade.",
        ],
        "commands": [
            "sudo apt update && sudo apt upgrade openssh-server",
        ],
    },
    # --- Web ---------------------------------------------------------------------
    "web_sensitive_exposed": {
        "title": "Arquivo sensível exposto",
        "severity": "critico",
        "why": "O servidor respondeu 200 para um arquivo como .env ou .git: segredos podem ter vazado.",
        "steps": [
            "Tire o arquivo da pasta pública agora.",
            "Considere vazados todos os segredos dele: troque senhas do banco, chaves de API e tokens.",
            "Bloqueie arquivos ocultos e de backup no servidor web.",
            "Confira no log quem mais baixou o arquivo.",
        ],
        "commands": [
            "# nginx: dentro do bloco server",
            "location ~ /\\.(?!well-known) { deny all; }",
            "location ~* \\.(bak|old|sql|swp|zip|tar\\.gz)$ { deny all; }",
            "curl -I https://seu-site/.env     # precisa responder 403 ou 404",
        ],
    },
    "web_webshell": {
        "title": "Script PHP executado na pasta de uploads (webshell)",
        "severity": "critico",
        "why": ("A pasta de uploads só deveria ter imagens e documentos. Um .php ali que responde 200 quase sempre é "
                "uma webshell: o atacante enviou um arquivo pelo site e agora roda comandos no servidor (MITRE T1505.003)."),
        "steps": [
            "Tire o site do ar (ou bloqueie o IP) antes de mexer: a webshell dá controle do servidor.",
            "Guarde uma cópia do arquivo para investigar e apague-o da pasta de uploads.",
            "Procure outros .php em uploads e arquivos do WordPress alterados (wp core verify-checksums).",
            "Troque as senhas do painel, do banco e do FTP/SSH; atualize WordPress, temas e plugins.",
            "Proíba PHP na pasta de uploads no servidor web (configuração abaixo).",
        ],
        "commands": [
            "find wp-content/uploads -name '*.php*' -o -name '*.phtml' -o -name '*.phar'",
            "wp core verify-checksums && wp plugin verify-checksums --all",
            "# nginx, dentro do server { }:",
            "location ~* /(?:uploads|files)/.*\\.(?:php\\d?|phtml|phar)$ { deny all; }",
        ],
    },
    "web_wp_xmlrpc": {
        "title": "Brute force pelo XML-RPC do WordPress",
        "severity": "alto",
        "why": ("O xmlrpc.php aceita login e, com system.multicall, testa centenas de senhas num pedido só, "
                "passando por baixo do limite de tentativas do wp-login.php."),
        "steps": [
            "Se não usa o app do WordPress nem Jetpack, desligue o XML-RPC.",
            "Ative o 2FA para todos os administradores do WordPress.",
            "Bloqueie os IPs no firewall ou com o fail2ban (filtro wordpress).",
        ],
        "commands": [
            "# nginx, dentro do server { }:",
            "location = /xmlrpc.php { deny all; }",
            "# ou, no WordPress (functions.php ou um plugin):",
            "add_filter('xmlrpc_enabled', '__return_false');",
        ],
    },
    "web_wp_user_enum": {
        "title": "Descoberta de usuários do WordPress",
        "severity": "medio",
        "why": ("Pedidos para ?author=N ou /wp-json/wp/v2/users revelam o nome de login dos autores: é o primeiro "
                "passo de um brute force, que depois só precisa adivinhar a senha."),
        "steps": [
            "Bloqueie a listagem de usuários pela API REST para quem não está logado.",
            "Redirecione ?author=N para a página inicial.",
            "Use nomes de login diferentes do nome mostrado nos posts e ative o 2FA.",
        ],
        "commands": [
            "# nginx, dentro do server { }:",
            "if ($args ~* \"(^|&)author=\\d+\") { return 403; }",
            "location ~* ^/wp-json/wp/v2/users { return 403; }",
        ],
    },
    "web_wp_plugin_scan": {
        "title": "Procura por plugins e temas vulneráveis",
        "severity": "medio",
        "why": ("O atacante pediu o readme.txt de muitos plugins e temas para descobrir quais você usa, e em que "
                "versão, e escolher uma falha conhecida para explorar (comum no WPScan)."),
        "steps": [
            "Atualize o WordPress, os plugins e os temas; ative as atualizações automáticas.",
            "Apague plugins e temas que não usa (desativado não basta: o arquivo continua lá).",
            "Bloqueie o acesso aos arquivos readme/changelog dos plugins.",
        ],
        "commands": [
            "wp plugin list --update=available && wp plugin update --all",
            "wp plugin delete $(wp plugin list --status=inactive --field=name)",
            "location ~* /wp-content/(?:plugins|themes)/.*/(?:readme|changelog)\\.(?:txt|md)$ { deny all; }",
        ],
    },
    "web_login_compromise": {
        "title": "Login aceito depois de brute force no site",
        "severity": "critico",
        "why": "A conta foi acessada depois de várias senhas erradas: provável senha descoberta.",
        "steps": [
            "Troque a senha da conta e encerre todas as sessões abertas.",
            "Ative 2FA para os usuários, começando pelos administradores.",
            "Revise o que a conta fez depois do login.",
        ],
        "commands": [],
    },
    "web_rce": {
        "title": "Tentativa de execução de comandos (RCE)",
        "severity": "alto",
        "why": "O atacante tenta rodar comandos no servidor (injeção de comando, Log4Shell, Shellshock).",
        "steps": [
            "Nunca passe entrada do usuário para o shell; use listas de argumentos sem shell=True.",
            "Atualize bibliotecas e o servidor (Log4j 2.17.1+, bash corrigido).",
            "Rode a aplicação com um usuário sem privilégios e sem saída livre para a internet.",
            "Se alguma dessas requisições teve resposta 200, investigue o servidor.",
        ],
        "commands": [
            "subprocess.run([\"ping\", \"-c\", \"1\", host])   # e não os.system(f\"ping {host}\")",
        ],
    },
    "web_sqli": {
        "title": "Tentativa de SQL injection",
        "severity": "alto",
        "why": "Se a consulta for montada com texto do usuário, o atacante lê ou apaga o banco.",
        "steps": [
            "Use consultas parametrizadas (ou um ORM) em todo acesso ao banco.",
            "Dê ao usuário do banco só as permissões que a aplicação precisa.",
            "Um WAF (ModSecurity + OWASP CRS) ajuda como camada extra, não como correção.",
            "Respostas 200 com tamanho fora do normal podem indicar vazamento: confira.",
        ],
        "commands": [
            "cur.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))   # certo",
            "cur.execute(f\"SELECT * FROM users WHERE id = {user_id}\")       # vulnerável",
        ],
    },
    "web_traversal": {
        "title": "Tentativa de path traversal (../)",
        "severity": "alto",
        "why": "O atacante tenta ler arquivos fora da pasta do site, como /etc/passwd.",
        "steps": [
            "Não monte caminhos de arquivo com texto do usuário; use uma lista de arquivos permitidos.",
            "Se precisar, normalize o caminho e confira que ele continua dentro da pasta permitida.",
            "Rode a aplicação com um usuário que não consegue ler arquivos do sistema.",
        ],
        "commands": [
            "path = (BASE / nome).resolve()",
            "if not path.is_relative_to(BASE): abort(404)",
        ],
    },
    "web_xss": {
        "title": "Tentativa de XSS",
        "severity": "medio",
        "why": "Se a página devolver o texto sem escapar, o script roda no navegador das vítimas.",
        "steps": [
            "Escape toda saída (templates com autoescape, como Jinja2 e React, já fazem isso).",
            "Adicione um Content-Security-Policy que bloqueie scripts inline.",
            "Marque os cookies de sessão como HttpOnly.",
        ],
        "commands": [
            "Content-Security-Policy: default-src 'self'; script-src 'self'",
        ],
    },
    "web_login_bruteforce": {
        "title": "Brute force no login do site",
        "severity": "alto",
        "why": "Muitas senhas erradas seguidas no formulário de login.",
        "steps": [
            "Limite tentativas por conta e por IP, com bloqueio temporário.",
            "Ofereça 2FA e incentive senhas longas.",
            "No WordPress, desative o xmlrpc.php se não usa.",
            "fail2ban também funciona com o log do nginx.",
        ],
        "commands": [
            "# nginx: até 5 tentativas por minuto por IP no login",
            "limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;",
            "location = /wp-login.php { limit_req zone=login burst=5; ... }",
        ],
    },
    "web_sensitive_probe": {
        "title": "Procura por arquivos sensíveis",
        "severity": "medio",
        "why": "Robôs testam .env, .git e backups em todo site; nenhum respondeu 200 aqui.",
        "steps": [
            "Garanta que .env, .git e backups nunca fiquem na pasta pública.",
            "Bloqueie arquivos ocultos no servidor web (veja o bloco de nginx acima).",
        ],
        "commands": [
            "location ~ /\\.(?!well-known) { deny all; }",
        ],
    },
    "web_scanning": {
        "title": "Varredura do site",
        "severity": "baixo",
        "why": "Muitos 404 seguidos ou ferramenta de varredura: o atacante mapeia o site.",
        "steps": [
            "Mantenha o site, plugins e o servidor web atualizados.",
            "Remova páginas de exemplo, painéis e instaladores que não usa.",
            "O filtro nginx-botsearch do fail2ban bloqueia quem gera muitos 404.",
        ],
        "commands": [],
    },
    # --- Banco de dados (MySQL, MariaDB, PostgreSQL) ---------------------------------
    "db_compromise": {
        "title": "Login no banco aceito depois de brute force",
        "severity": "critico",
        "why": "A senha de uma conta do banco foi descoberta: o atacante pode ler, alterar ou apagar os dados.",
        "steps": [
            "Bloqueie o IP no firewall e troque na hora a senha da conta atacada.",
            "Veja o que essa conta fez: conexões abertas agora, consultas recentes, tabelas e usuários novos.",
            "Revogue privilégios que a conta não precisa (nada de SUPER/superuser para a aplicação).",
            "Se houver dado pessoal envolvido, trate como incidente: avise quem precisa saber.",
        ],
        "commands": [
            "-- MySQL: quem está conectado e contas existentes",
            "SHOW PROCESSLIST; SELECT user, host FROM mysql.user;",
            "ALTER USER 'conta'@'%' IDENTIFIED BY 'senha-nova-longa';",
            "-- PostgreSQL",
            "SELECT usename, client_addr, query FROM pg_stat_activity;",
            "ALTER ROLE conta WITH PASSWORD 'senha-nova-longa';",
        ],
    },
    "db_bruteforce": {
        "title": "Brute force no banco de dados",
        "severity": "alto",
        "why": "Muitas senhas erradas do mesmo IP: alguém está tentando adivinhar a senha do banco.",
        "steps": [
            "O banco não deveria aceitar conexões da internet: limite a porta à rede interna (ver abaixo).",
            "Use senhas longas e únicas para cada conta, e nunca a conta root/postgres para a aplicação.",
            "Bloqueie os IPs no firewall (o fail2ban tem filtros para MySQL e PostgreSQL).",
        ],
        "commands": [
            "sudo ufw deny 3306/tcp; sudo ufw deny 5432/tcp     # fecha a porta para a internet",
            "# MySQL (my.cnf): bind-address = 127.0.0.1",
            "# PostgreSQL (postgresql.conf): listen_addresses = 'localhost'",
        ],
    },
    "db_spraying": {
        "title": "Várias contas do banco testadas",
        "severity": "medio",
        "why": "O mesmo IP tentou várias contas (root, admin, postgres...): é uma lista pronta de nomes.",
        "steps": [
            "Apague contas padrão e de teste que não usa.",
            "Permita login só de hosts conhecidos (usuario@'10.0.0.%' no MySQL, pg_hba.conf no PostgreSQL).",
        ],
        "commands": [
            "SELECT user, host FROM mysql.user;            -- MySQL",
            "SELECT rolname FROM pg_roles WHERE rolcanlogin; -- PostgreSQL",
        ],
    },
    "db_exposed": {
        "title": "Banco de dados aberto para a internet",
        "severity": "alto",
        "why": ("Chegaram tentativas de login de IPs de fora da rede interna: a porta do banco está acessível pela "
                "internet. Bancos quase nunca precisam disso, e robôs procuram essas portas o tempo todo."),
        "steps": [
            "Faça o banco escutar só na rede interna ou em localhost.",
            "Feche a porta no firewall e no painel da hospedagem (security group).",
            "Se precisar acessar de fora, use VPN ou túnel SSH, nunca a porta aberta.",
        ],
        "commands": [
            "# MySQL (/etc/mysql/mysql.conf.d/mysqld.cnf): bind-address = 127.0.0.1",
            "# PostgreSQL (postgresql.conf): listen_addresses = 'localhost'",
            "sudo ufw deny 3306/tcp && sudo ufw deny 5432/tcp",
            "ssh -L 5432:localhost:5432 usuario@servidor    # acesso de fora por túnel SSH",
        ],
    },
    # --- Integridade do monitoramento (vêm do agente, não da análise do log) ------
    "agent_silent": {
        "title": "O agente parou de enviar logs",
        "severity": "alto",
        "why": ("Sem logs, nenhum ataque novo aparece aqui. Quem invade um servidor costuma desligar o envio "
                "de logs para agir sem ser visto; também pode ser só o servidor desligado ou sem internet."),
        "steps": [
            "Confira se o servidor está ligado e com internet.",
            "Veja se o agente está rodando. Instalado como serviço, ele volta sozinho depois de reiniciar.",
            "Se ninguém da equipe parou o agente, trate como suspeito: veja quem entrou no servidor nesse período.",
            "Quando o agente voltar, as linhas do período sem sinal chegam e são analisadas: confira os alertas novos.",
        ],
        "commands": [
            "systemctl status 'log-analyzer-agent-*'  # instalado como serviço",
            "pgrep -af agent.py                   # o agente está rodando?",
            "last -i | head -20                   # quem entrou no servidor",
            "sudo journalctl --since '2 hours ago' | grep -iE 'sshd|sudo'",
        ],
    },
    "new_login_ip_privileged": {
        "title": "Conta de administrador entrou de um IP novo",
        "severity": "alto",
        "why": ("Login aceito numa conta que manda no servidor (root, admin, postgres...), vindo de um lugar de onde "
                "ela nunca tinha entrado. Pode ser a própria pessoa viajando, ou a senha ou a chave vazou."),
        "steps": [
            "Pergunte ao dono da conta se foi ele (e de onde).",
            "Se não foi: troque a senha ou a chave na hora, derrube as sessões e trate como invasão.",
            "Se foi, marque como resolvido: o IP passa a ser conhecido e não avisa de novo.",
        ],
        "commands": ["who -a                     # quem está conectado agora", "last -i | head -20"],
    },
    "new_login_ip": {
        "title": "Conta entrou de um IP novo",
        "severity": "medio",
        "why": ("Login aceito vindo de um lugar de onde essa conta nunca tinha entrado. Na maioria das vezes é a "
                "própria pessoa em outra rede; às vezes é senha vazada, que entra sem precisar de brute force."),
        "steps": [
            "Confirme com o dono da conta se foi ele.",
            "Se não foi: troque a senha, derrube as sessões e veja o que a conta fez.",
        ],
        "commands": ["last -i | head -20"],
    },
    "agent_flood": {
        "title": "Chave do agente mandando muito mais do que o normal",
        "severity": "alto",
        "why": ("A chave passou do limite de linhas ou de envios por minuto. Pode ser tráfego fora do normal no "
                "servidor, ou a chave vazou e alguém está mandando linhas falsas para encher o sistema ou criar "
                "alertas falsos."),
        "steps": [
            "Veja se o servidor está com movimento fora do normal (ataque grande, robô, erro em loop).",
            "Se não está, gere uma nova chave na página da aplicação e atualize o agente: a antiga para na hora.",
            "Se o movimento é normal e grande, aumente o limite de linhas por minuto da aplicação.",
        ],
        "commands": ["sudo wc -l /var/log/auth.log /var/log/nginx/access.log", "sudo tail -f /var/log/nginx/access.log"],
    },
    "file_critical": {
        "title": "Mudança perigosa em arquivo do sistema",
        "severity": "critico",
        "why": ("Conta nova com UID 0 (outro root), chave nova no authorized_keys do root ou /etc/ld.so.preload "
                "criado (técnica de rootkit para esconder processos). É assim que um invasor garante que volta."),
        "steps": [
            "Trate como invasão: guarde as evidências e isole o servidor se ele pode estar dentro.",
            "Confira o arquivo apontado no alerta e desfaça a mudança se ninguém da equipe a fez.",
            "Remova a conta com UID 0, a chave desconhecida ou o /etc/ld.so.preload (e a biblioteca que ele carrega).",
            "Siga o roteiro de invasão de servidor: senhas, contas, cron e serviços.",
        ],
        "commands": [
            "awk -F: '$3 == 0' /etc/passwd                 # só o root deveria aparecer",
            "sudo cat /root/.ssh/authorized_keys | ssh-keygen -lf -",
            "cat /etc/ld.so.preload; ls -la /etc/ld.so.preload",
        ],
    },
    "file_changed": {
        "title": "Arquivo crítico alterado no servidor",
        "severity": "alto",
        "why": ("Mudou um arquivo que controla quem entra e o que roda: contas, sudo, chaves SSH, cron, serviços ou "
                "a configuração do SSH. Pode ser manutenção; se ninguém da equipe fez, é a porta de volta de um invasor."),
        "steps": [
            "Pergunte à equipe quem mudou o arquivo e por quê (a hora está no alerta).",
            "Se foi manutenção, marque como resolvido com uma nota: uma próxima mudança reabre o alerta.",
            "Se ninguém fez, trate como invasão: veja quem entrou no servidor nessa hora.",
        ],
        "commands": [
            "sudo ls -la --time-style=full-iso ARQUIVO",
            "last -i | head -20                          # quem estava no servidor",
            "sudo journalctl --since '1 hour ago' | grep -iE 'sudo|sshd'",
        ],
    },
    "canary_credential": {
        "title": "Isca acionada: credencial falsa usada",
        "severity": "critico",
        "why": ("Alguém tentou entrar com o usuário da credencial isca, que só existe dentro de um arquivo no seu "
                "servidor. Para saber esse nome, a pessoa leu o arquivo: está (ou esteve) lá dentro."),
        "steps": [
            "Trate como invasão confirmada: guarde as evidências e bloqueie o IP.",
            "Descubra como o arquivo foi lido: quem tem acesso ao servidor, backups expostos, falha no site.",
            "Troque as senhas de verdade que estavam no mesmo servidor ou perto da isca.",
            "Depois de limpar, crie uma isca nova (a antiga já foi descoberta).",
        ],
        "commands": [],
    },
    "canary_file": {
        "title": "Isca acionada: arquivo isca aberto",
        "severity": "critico",
        "why": ("O arquivo isca foi aberto. Ninguém tem motivo para abri-lo: quem abre está vasculhando o servidor "
                "atrás de senhas. Cuidado só com backup e antivírus, que também leem arquivos."),
        "steps": [
            "Veja quem estava no servidor na hora em que o arquivo foi aberto.",
            "Se não foi um backup ou antivírus, trate como invasão: guarde as evidências e siga o roteiro.",
            "Rearme a isca depois de investigar: sudo touch ARQUIVO.",
        ],
        "commands": ["last -i | head -20", "sudo ausearch -f ARQUIVO   # se o auditd estiver ligado"],
    },
    "canary_url": {
        "title": "Isca acionada: endereço escondido visitado",
        "severity": "alto",
        "why": ("Alguém foi até o endereço isca, que não existe e só aparece no robots.txt ou num comentário do HTML. "
                "É um robô ou pessoa vasculhando o site atrás de áreas escondidas."),
        "steps": [
            "Bloqueie o IP: ele está mapeando o site para atacar.",
            "Confira os outros alertas desse IP (botão Tudo deste IP).",
        ],
        "commands": [],
    },
    "log_tampered": {
        "title": "Log adulterado no Log Analyzer",
        "severity": "critico",
        "why": ("O selo de integridade das linhas guardadas não fecha: uma linha foi alterada, apagada ou "
                "inserida direto no banco, depois de chegar. Só quem tem acesso ao servidor do Log Analyzer "
                "consegue fazer isso."),
        "steps": [
            "Veja na página da aplicação a partir de qual linha a cadeia quebrou.",
            "Baixe o pacote de evidências agora, antes de qualquer mudança: ele registra o estado atual.",
            "Confira quem acessou o servidor do Log Analyzer (SSH, painel da hospedagem) e troque as senhas.",
            "Compare com o backup cifrado mais recente: as linhas dele mostram como o log estava.",
        ],
        "commands": [
            "docker compose logs app | grep -i -E 'erro|error'",
            "last -i | head -20                    # quem entrou no servidor do Log Analyzer",
            "sh deploy/backup.sh                   # guarde o estado atual antes de mexer",
        ],
    },
    "log_cleared": {
        "title": "Log apagado ou zerado no servidor",
        "severity": "alto",
        "why": ("O arquivo de log diminuiu sem ser uma rotação, ou sumiu. Apagar o log é o jeito mais comum de "
                "esconder uma invasão (MITRE T1070.002). As linhas que o agente já enviou continuam guardadas aqui."),
        "steps": [
            "Pergunte à equipe se alguém limpou o log de propósito.",
            "Se o logrotate usa copytruncate, isso acontece em toda rotação: marque como falso positivo.",
            "Confira os alertas e o painel do período antes da limpeza: a evidência está aqui, fora do servidor.",
            "Sem explicação, trate como invasão: siga os passos de \"Login aceito depois de brute force\".",
        ],
        "commands": [
            "ls -li /var/log/auth.log*              # tamanho e inode dos arquivos",
            "grep -rl copytruncate /etc/logrotate.d/ # rotação que zera o arquivo",
            "last -i | head -20                     # quem entrou no servidor",
            "sudo journalctl --since today | grep -iE 'sshd|sudo'",
        ],
    },
}


def finding(kind: str, occurrences: list[tuple], extra: list[tuple] = ()) -> dict:
    """Junta a recomendação com o que foi encontrado no log.

    occurrences: (ip, linha, horário) de cada vez que o ataque aconteceu, na ordem do log.
    extra: (ip, linha) que servem de evidência sem ser ocorrência nova (ex.: a sessão aberta depois).
    O resultado traz o total e o detalhe por IP, usado na triagem de alertas.
    """
    info = REMEDIATION[kind]
    per_ip = {}
    for ip, line, when in occurrences:
        p = per_ip.setdefault(ip, {"count": 0, "lines": [], "first_time": when, "last_time": when, "last_line": line})
        p["count"] += 1
        p["last_time"] = when
        p["last_line"] = max(p["last_line"], line)
        if len(p["lines"]) < 8:
            p["lines"].append(line)
    for ip, line in extra:
        if ip in per_ip and line not in per_ip[ip]["lines"]:
            per_ip[ip]["lines"].append(line)
    evidence = {n for p in per_ip.values() for n in p["lines"][:2]} | {line for _, line in extra}
    return {
        "type": kind,
        "title": info["title"],
        "severity": info["severity"],
        "why": info["why"],
        "steps": info["steps"],
        "commands": info["commands"],
        "ips": list(per_ip),
        "count": len(occurrences),
        "evidence": sorted(evidence)[:8],
        "per_ip": per_ip,
    }


def sort_findings(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: (SEVERITY_ORDER[f["severity"]], -f["count"]))
