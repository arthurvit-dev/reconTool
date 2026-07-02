Ferramenta em Python que fiz para automatizar a etapa de reconhecimento em um pentest. 
Desenvolvi esse projeto para automatizar parte da etapa de reconhecimento em um pentest, colocando em prática conceitos que venho estudando em segurança ofensiva.

O script faz três coisas:

- Testa uma lista de subdomínios comuns via DNS, pra ver quais existem
- Escaneia portas comuns (HTTP, SSH, FTP, RDP, MySQL etc.) pra identificar serviços expostos
- Verifica se o site usa headers de segurança HTTP (CSP, HSTS, X-Frame-Options)

No final, tudo é salvo em um relatório JSON.

## Uso ético

Só rode isso em domínios que você tem autorização pra testar. Usei o `scanme.nmap.org` 
pra testar o script, que é um domínio que o próprio projeto Nmap disponibiliza 
publicamente pra esse tipo de prática. Escanear domínio de terceiros sem permissão 
é ilegal, mesmo que seja "só reconhecimento".

## Demonstração:

--Inicialização:
A ferramenta inicia identificando o alvo informado e preparando as etapas do reconhecimento.

![Inicialização da ferramenta](imagens/incializacao.png)

---

--Scan e análise:
Durante a execução são realizados o scan de portas e a análise dos principais headers de segurança HTTP.

![Scan e análise](imagens/scan_analise.png)

---

--Relatório gerado:
Ao final, todas as informações coletadas são exportadas automaticamente para um arquivo JSON.

![Relatório JSON](imagens/resultado_json.png)

## Como rodar

Instala a dependência:

```bash
pip install requests
```

E roda:

```bash
python recon_tool.py scanme.nmap.org
```

Dá pra pular alguma etapa também:

```bash
python recon_tool.py scanme.nmap.org --skip-subdomains
```

Ou usar uma wordlist própria de subdomínios com `-w minha_wordlist.txt`, e mudar o 
nome do relatório com `-o nome.json`.

Importante: informe apenas o domínio ou IP. Não use http:// ou https://, se não da erro, pois a ferramenta adiciona o protocolo automaticamente durante a verificação dos headers HTTP.

## Como funciona por dentro

A enumeração de subdomínios e o scan de portas rodam em paralelo usando threads 
(`ThreadPoolExecutor`), então em vez de testar um subdomínio ou uma porta por vez, 
o script testa vários ao mesmo tempo — o que deixa o processo bem mais rápido.

Já a checagem de headers faz uma requisição HTTP/HTTPS pro alvo e compara a resposta 
com uma lista de headers de segurança esperados, apontando quais estão faltando.

## O que aprendi/próximos passos

Testando no scanme.nmap.org percebi que o servidor roda Apache 2.4.7 (bem desatualizado) 
e não usa nenhum header de segurança — algo que reforça na prática porque essas 
checagens básicas importam tanto em uma avaliação de segurança.

Ideias pra evoluir: detectar tecnologias usadas no site (WordPress, Cloudflare etc.), 
exportar relatório em HTML, e adicionar controle de velocidade do scan.