FROM node:22-alpine

WORKDIR /app
COPY package.json LICENSE README.md ./
COPY bin/ ./bin/
COPY src/ ./src/

RUN chmod +x /app/bin/viper-audit.mjs && ln -s /app/bin/viper-audit.mjs /usr/local/bin/viper-audit

ENTRYPOINT ["viper-audit"]
CMD ["--help"]
