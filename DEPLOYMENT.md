# Hidden Hydra - Deployment Guide

## 🚀 Rodando Localmente (Localhost)

### Pré-requisitos
- Node.js 18+ instalado
- npm ou yarn instalado

### Passo 1: Preparar o Projeto
1. Baixe todos os arquivos do projeto Lovable
2. Crie uma pasta local: `hidden-hydra-app`
3. Copie todos os arquivos src/, public/, e arquivos de configuração

### Passo 2: Criar package.json
Crie um arquivo `package.json` na raiz do projeto:

```json
{
  "name": "hidden-hydra",
  "private": true,
  "version": "1.0.0",
  "type": "module",
  "scripts": {
    "dev": "vite",
    "build": "tsc && vite build",
    "preview": "vite preview",
    "lint": "eslint . --ext ts,tsx --report-unused-disable-directives --max-warnings 0"
  },
  "dependencies": {
    "@hookform/resolvers": "^3.10.0",
    "@radix-ui/react-accordion": "^1.2.11",
    "@radix-ui/react-alert-dialog": "^1.1.14",
    "@radix-ui/react-aspect-ratio": "^1.1.7",
    "@radix-ui/react-avatar": "^1.1.10",
    "@radix-ui/react-checkbox": "^1.3.2",
    "@radix-ui/react-collapsible": "^1.1.11",
    "@radix-ui/react-context-menu": "^2.2.15",
    "@radix-ui/react-dialog": "^1.1.14",
    "@radix-ui/react-dropdown-menu": "^2.1.15",
    "@radix-ui/react-hover-card": "^1.1.14",
    "@radix-ui/react-label": "^2.1.7",
    "@radix-ui/react-menubar": "^1.1.15",
    "@radix-ui/react-navigation-menu": "^1.2.13",
    "@radix-ui/react-popover": "^1.1.14",
    "@radix-ui/react-progress": "^1.1.7",
    "@radix-ui/react-radio-group": "^1.3.7",
    "@radix-ui/react-scroll-area": "^1.2.9",
    "@radix-ui/react-select": "^2.2.5",
    "@radix-ui/react-separator": "^1.1.7",
    "@radix-ui/react-slider": "^1.3.5",
    "@radix-ui/react-slot": "^1.2.3",
    "@radix-ui/react-switch": "^1.2.5",
    "@radix-ui/react-tabs": "^1.1.12",
    "@radix-ui/react-toast": "^1.2.14",
    "@radix-ui/react-toggle": "^1.1.9",
    "@radix-ui/react-toggle-group": "^1.1.10",
    "@radix-ui/react-tooltip": "^1.2.7",
    "@tanstack/react-query": "^5.83.0",
    "class-variance-authority": "^0.7.1",
    "clsx": "^2.1.1",
    "cmdk": "^1.1.1",
    "date-fns": "^3.6.0",
    "embla-carousel-react": "^8.6.0",
    "input-otp": "^1.4.2",
    "lucide-react": "^0.462.0",
    "next-themes": "^0.3.0",
    "react": "^18.3.1",
    "react-day-picker": "^8.10.1",
    "react-dom": "^18.3.1",
    "react-hook-form": "^7.61.1",
    "react-resizable-panels": "^2.1.9",
    "react-router-dom": "^6.30.1",
    "recharts": "^2.15.4",
    "sonner": "^1.7.4",
    "tailwind-merge": "^2.6.0",
    "tailwindcss-animate": "^1.0.7",
    "vaul": "^0.9.9",
    "zod": "^3.25.76"
  },
  "devDependencies": {
    "@types/react": "^18.3.12",
    "@types/react-dom": "^18.3.1",
    "@typescript-eslint/eslint-plugin": "^8.15.0",
    "@typescript-eslint/parser": "^8.15.0",
    "@vitejs/plugin-react": "^4.3.3",
    "autoprefixer": "^10.4.20",
    "eslint": "^9.15.0",
    "eslint-plugin-react-hooks": "^5.0.0",
    "eslint-plugin-react-refresh": "^0.4.14",
    "postcss": "^8.5.0",
    "tailwindcss": "^3.4.15",
    "typescript": "~5.6.2",
    "vite": "^5.4.10"
  }
}
```

### Passo 3: Instalar Dependências
```bash
cd hidden-hydra-app
npm install
# ou
yarn install
```

### Passo 4: Executar Localmente
```bash
npm run dev
# ou
yarn dev
```

Acesse: `http://localhost:5173`

---

## 🌐 Deploy em Seu Próprio Domínio

### Opção 1: Netlify (Recomendado)
1. Faça build do projeto: `npm run build`
2. Faça upload da pasta `dist/` no Netlify
3. Configure seu domínio personalizado

### Opção 2: Vercel
1. Conecte seu repositório GitHub ao Vercel
2. Configure o build command: `npm run build`
3. Configure o output directory: `dist`
4. Adicione seu domínio personalizado

### Opção 3: Servidor Próprio (Apache/Nginx)
1. Execute: `npm run build`
2. Copie o conteúdo da pasta `dist/` para seu servidor
3. Configure seu servidor web para servir arquivos estáticos

#### Configuração Nginx:
```nginx
server {
    listen 80;
    server_name seudominio.com;
    
    location / {
        root /path/to/dist;
        try_files $uri $uri/ /index.html;
    }
}
```

#### Configuração Apache (.htaccess):
```apache
Options -MultiViews
RewriteEngine On
RewriteCond %{REQUEST_FILENAME} !-f
RewriteRule ^ index.html [QR,L]
```

### Opção 4: GitHub Pages
1. Instale gh-pages: `npm install --save-dev gh-pages`
2. Adicione no package.json:
```json
{
  "scripts": {
    "deploy": "npm run build && gh-pages -d dist"
  },
  "homepage": "https://seuusername.github.io/hidden-hydra"
}
```
3. Execute: `npm run deploy`

---

## 🔧 Configurações Importantes

### 1. Configurar Base Path (se necessário)
No `vite.config.ts`, adicione:
```typescript
export default defineConfig({
  plugins: [react()],
  base: '/caminho-do-seu-app/' // se hospedar em subpasta
})
```

### 2. Configurar HTTPS
Para produção, sempre use HTTPS. A maioria dos provedores oferece SSL gratuito.

### 3. Configurar Backend
Se você quiser conectar com o backend Python:
1. Configure CORS no backend
2. Atualize as URLs de API no frontend
3. Configure variáveis de ambiente

---

## 📝 Estrutura de Arquivos Necessários

```
hidden-hydra-app/
├── public/
│   ├── index.html
│   └── robots.txt
├── src/
│   ├── components/
│   ├── pages/
│   ├── assets/
│   ├── lib/
│   ├── hooks/
│   ├── App.tsx
│   ├── main.tsx
│   └── index.css
├── package.json
├── vite.config.ts
├── tailwind.config.ts
├── tsconfig.json
├── tsconfig.app.json
├── tsconfig.node.json
└── postcss.config.js
```

---

## 🚨 Troubleshooting

### Problema: Rotas não funcionam
**Solução**: Configure fallback para index.html no seu servidor

### Problema: Assets não carregam
**Solução**: Verifique o `base` path no vite.config.ts

### Problema: Build falha
**Solução**: Verifique se todas as dependências estão instaladas

---

## 📞 Suporte

Para problemas específicos de deployment:
1. Verifique os logs do build
2. Teste localmente primeiro
3. Verifique configurações de CORS se usar backend
4. Use ferramentas como Lighthouse para performance

**Sucesso! Agora você tem total controle sobre sua aplicação Hidden Hydra! 🎉**