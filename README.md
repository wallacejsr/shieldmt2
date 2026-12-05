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

## Imagem do jogo nas ocorrências

1. No SQL Editor do Supabase, execute `migracao-imagens.sql` no mesmo banco da API.
2. Publique o `app.py` desta pasta na Vercel com a variável de produção `AZRAEL_SHIELD_IMAGES=1`. Use o token do leitor já configurado.
3. No `azrael-support.ini` ao lado do cliente de teste, adicione `DetectionImages=1` à seção `[Support]`.
4. Para validar a captura, use um perfil do Windows com autorização já registrada. Entre no jogo e pressione **Ctrl+F12** no cliente preparado para teste. Na aba **Ocorrências** do painel, abra a nova ocorrência e clique em **Consultar imagem**.

O quadro é copiado em memória a partir do back buffer do jogo quando a janela está ativa. O cliente consulta a autorização salva no perfil do Windows. Em perfis sem autorização, a captura fica desativada.

O cliente grava em JPEG com resolução de até 1920 × 1080, limitada pela resolução real do jogo. O tamanho máximo do arquivo continua em 691.254 bytes. A API e o painel também aceitam o BMP dos clientes anteriores.

As imagens ficam consultáveis por sete dias. A API remove as linhas expiradas na próxima submissão. Para exclusão em horário fixo mesmo sem novos envios, agende no banco a instrução abaixo para execução diária.

```sql
DELETE FROM shield_support.images
WHERE received_at <= EXTRACT(EPOCH FROM NOW())::bigint - 604800;
```

O painel só consulta imagens associadas a uma ocorrência do jogo com código e referência correspondentes. Uma imagem fornecida pelo cliente serve como contexto de análise.
