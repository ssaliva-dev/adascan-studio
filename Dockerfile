FROM mcr.microsoft.com/playwright:v1.58.2-jammy

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

COPY tsconfig.json README.md ./
COPY src ./src
COPY tests ./tests
COPY public ./public

RUN npm run build
RUN mkdir -p /app/reports

EXPOSE 4173

CMD ["npm", "run", "dashboard", "--", "--host", "0.0.0.0", "--port", "4173", "--dir", "/app/reports", "--scanWorkers", "1"]
