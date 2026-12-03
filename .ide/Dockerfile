FROM ubuntu:24.04

# install vscode and extension
RUN apt update && apt install -y curl wget git build-essential libssl-dev
RUN curl -fsSL https://code-server.dev/install.sh | sh &&\
    code-server --install-extension redhat.vscode-yaml &&\
    code-server --install-extension orta.vscode-jest &&\
    code-server --install-extension dbaeumer.vscode-eslint &&\
    code-server --install-extension eamodio.gitlens &&\
    echo done
RUN apt-get install -y openssh-server
RUN curl -sL https://deb.nodesource.com/setup_24.x | bash
RUN apt install nodejs -y
# 指定字符集支持命令行输入中文（根据需要选择字符集）
ENV LANG C.UTF-8
ENV LANGUAGE C.UTF-8