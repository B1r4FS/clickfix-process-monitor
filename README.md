ClickFix Process Monitor

Script de detecção comportamental do Windows focado na identificação de padrões suspeitos de execução de comandos, comumente associados a campanhas de engenharia social como o ClickFix e vetores de ataque similares.

Visão Geral

Este projeto monitora eventos de criação de processos do Windows e detecta padrões de execução potencialmente maliciosos envolvendo PowerShell, CMD, MSHTA, WScript, comandos codificados e indicadores de download remoto.

O objetivo é fornecer visibilidade da execução de comandos iniciada pelo usuário que pode burlar os mecanismos tradicionais de detecção baseados em exploits.

Como Funciona

O script analisa os Logs de Eventos de Segurança do Windows, especificamente o ID de Evento 4688, que registra eventos de criação de processos.

Ele busca padrões que indiquem potencial abuso, como tentativas de download remoto de scripts, execução de comandos codificados e argumentos suspeitos na linha de comando, comumente observados em ataques baseados em engenharia social.

Quando uma atividade suspeita é detectada, o script registra o carimbo de data/hora, o nome do host, a conta do usuário, o nome do processo e os detalhes da linha de comando.

Caso de Uso

Este projeto foi desenvolvido para visibilidade de equipes de segurança (Blue Team), demonstrações de monitoramento comportamental, pesquisa de segurança e ambientes de laboratório.

Este projeto não se destina a substituir uma solução EDR corporativa, mas sim a demonstrar a lógica de detecção e as capacidades de monitoramento.

Requisitos

Ambiente Windows
Python 3.x
Biblioteca pywin32

Aviso Legal

Este projeto destina-se estritamente a fins de defesa
