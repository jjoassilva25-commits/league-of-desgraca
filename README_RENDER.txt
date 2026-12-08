LEAGUE OF DESGRACA - ARQUIVOS PARA RENDER

Arquivos: main.py, requirements.txt, .gitignore e static/.

ATENCAO: jogadores.db foi removido deste pacote. O site iniciara com banco vazio.
O SQLite no disco efemero do Render Free pode ser apagado em reinicios/redeploys.
Antes de abrir cadastro/chat ao publico, configure armazenamento persistente ou um banco PostgreSQL.

Variaveis de ambiente recomendadas no Render:
SECRET_KEY = uma chave longa e aleatoria
SMTP_EMAIL = seu Gmail (opcional; necessario para envio de codigos)
SMTP_SENHA_APP = senha de app do Gmail (opcional; nunca coloque no GitHub)
DEVELOPER_USER = nome do usuario administrador (opcional)
DEVELOPER_PASSWORD_HASH = hash Werkzeug/PBKDF2 da senha do administrador (opcional)

Comando de inicializacao: gunicorn main:app
