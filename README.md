# API de suporte do Azrael Shield

Esta é a API HTTPS para publicar no projeto `shieldmt2` da Vercel. O painel de administração continua no computador do administrador.

1. No **SQL Editor** do projeto Shield no Supabase, execute `schema.sql`. O script cria o schema `shield_support` e as duas tabelas de suporte.
2. Abra **Connect** no Supabase e selecione **Transaction pooler**. Na Vercel, crie `DATABASE_URL` nas variáveis do ambiente **Production** com a URI completa do pooler. Use a senha do banco na URI. A API exige TLS e desativa prepared statements para usar o pooler em modo de transação.
3. Gere um token privado, por exemplo com `python -c "import secrets; print(secrets.token_urlsafe(32))"`. Adicione-o às variáveis **Production** na Vercel como `AZRAEL_SUPPORT_READER_TOKEN`.
4. Envie os arquivos deste pacote para a raiz do repositório da API. Se houver outro aplicativo no repositório, coloque-os numa subpasta e selecione-a como **Root Directory** na Vercel. A Vercel detecta o FastAPI pela aplicação em `app.py`. Use o projeto `shieldmt2` existente em **Settings → Git**, conecte o repositório e publique a branch de produção.
5. Abra `https://shieldmt2.vercel.app/` e confirme a resposta `Azrael Shield Support`. Essa rota verifica a publicação da API. Para verificar o banco, use **Solicitações** no painel com a configuração abaixo.

## Configuração local

No painel do Azrael Shield, use a versão com a aba **Solicitações**. Crie `data/support-reader.json` com os campos `origin` (`https://shieldmt2.vercel.app`) e `token` (o mesmo `AZRAEL_SUPPORT_READER_TOKEN`). Guarde o arquivo no computador administrativo, fora do repositório.

Ao lado do executável de teste, crie `azrael-support.ini`:

```ini
[Support]
Origin=https://shieldmt2.vercel.app
```

Entre no jogo com o executável de teste, pressione **Ctrl+F12**, clique em **Suporte** e envie uma descrição fictícia. Compare o protocolo exibido com o recebido em **Solicitações**. A versão normal do cliente usa a mesma configuração.

Coloque a URI do banco e o token somente nas configurações privadas. O repositório contém apenas código e instruções. Na instalação do painel, preserve o diretório `data` existente.
