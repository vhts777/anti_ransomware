# Hidden Hydra - Frontend Setup Guide

## 📋 O que você precisa baixar e instalar

### 1. **Node.js** (Obrigatório)
- **Download**: https://nodejs.org/
- **Versão**: 18.0.0 ou superior
- **Por que**: Runtime JavaScript para executar o projeto

**Verificar instalação**:
```bash
node --version
npm --version
```

---

### 2. **Editor de Código** (Recomendado)
- **Visual Studio Code**: https://code.visualstudio.com/
- **Extensões úteis**:
  - ES7+ React/Redux/React-Native snippets
  - Tailwind CSS IntelliSense
  - TypeScript Importer
  - Prettier - Code formatter

---

### 3. **Git** (Opcional, mas recomendado)
- **Download**: https://git-scm.com/
- **Por que**: Controle de versão e deploy

---

## 🛠️ Dependências do Projeto

### Dependências Principais
```json
{
  "react": "^18.3.1",
  "react-dom": "^18.3.1",
  "react-router-dom": "^6.30.1",
  "lucide-react": "^0.462.0",
  "tailwindcss": "^3.4.15",
  "@radix-ui/react-*": "Vários componentes UI"
}
```

### Dependências de Build
```json
{
  "vite": "^5.4.10",
  "typescript": "~5.6.2",
  "@vitejs/plugin-react": "^4.3.3"
}
```

---

## 📁 Estrutura de Arquivos Necessários

### Arquivos Obrigatórios:
```
📁 hidden-hydra-app/
├── 📄 package.json          (Configuração do projeto)
├── 📄 vite.config.ts        (Configuração do Vite)
├── 📄 tailwind.config.ts    (Configuração do Tailwind)
├── 📄 tsconfig.json         (Configuração TypeScript)
├── 📄 index.html            (HTML principal)
├── 📁 src/
│   ├── 📄 main.tsx         (Ponto de entrada)
│   ├── 📄 App.tsx          (Componente principal)
│   ├── 📄 index.css        (Estilos globais)
│   ├── 📁 components/      (Componentes React)
│   ├── 📁 pages/           (Páginas da aplicação)
│   ├── 📁 lib/             (Utilitários)
│   └── 📁 hooks/           (Custom hooks)
└── 📁 public/
    └── 📄 robots.txt
```

---

## ⚡ Comandos de Setup Rápido

### 1. Preparar Diretório
```bash
mkdir hidden-hydra-app
cd hidden-hydra-app
```

### 2. Inicializar Projeto
```bash
npm init -y
```

### 3. Instalar Dependências
```bash
# Dependências principais
npm install react react-dom react-router-dom
npm install lucide-react @tanstack/react-query
npm install class-variance-authority clsx tailwind-merge
npm install @radix-ui/react-toast @radix-ui/react-slot

# Dependências de desenvolvimento
npm install -D vite @vitejs/plugin-react
npm install -D typescript @types/react @types/react-dom
npm install -D tailwindcss postcss autoprefixer
npm install -D tailwindcss-animate
```

### 4. Configurar Tailwind
```bash
npx tailwindcss init -p
```

---

## 🚀 Como Executar

### Desenvolvimento
```bash
npm run dev
```
Acesse: `http://localhost:5173`

### Build para Produção
```bash
npm run build
```

### Preview da Build
```bash
npm run preview
```

---

## 🔧 Configurações Importantes

### 1. **Configuração do Vite** (vite.config.ts)
```typescript
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
})
```

### 2. **Configuração do Tailwind** (tailwind.config.ts)
```typescript
export default {
  content: [
    "./pages/**/*.{ts,tsx}",
    "./components/**/*.{ts,tsx}",
    "./app/**/*.{ts,tsx}",
    "./src/**/*.{ts,tsx}",
  ],
  theme: {
    extend: {
      // Configurações customizadas
    },
  },
  plugins: [require("tailwindcss-animate")],
}
```

---

## 📦 Alternativas de Instalação

### Usando Yarn
```bash
# Instalar Yarn
npm install -g yarn

# Usar Yarn ao invés de npm
yarn install
yarn dev
yarn build
```

### Usando pnpm
```bash
# Instalar pnpm
npm install -g pnpm

# Usar pnpm ao invés de npm
pnpm install
pnpm dev
pnpm build
```

---

## 🌐 Opções de Deploy

### 1. **Netlify** (Mais fácil)
- Arraste a pasta `dist/` no site do Netlify
- Configuração automática

### 2. **Vercel**
- Conecte com GitHub
- Deploy automático

### 3. **GitHub Pages**
- Gratuito para repositórios públicos
- Configuração via Actions

### 4. **Seu Próprio Servidor**
- Upload da pasta `dist/` via FTP
- Configurar servidor web (Apache/Nginx)

---

## ⚠️ Requisitos Mínimos do Sistema

- **RAM**: 4GB mínimo (8GB recomendado)
- **Espaço**: 500MB para Node.js + dependências
- **SO**: Windows 10+, macOS 10.15+, Linux (Ubuntu 18.04+)
- **Conexão**: Internet para download de dependências

---

## 🆘 Troubleshooting Comum

### Erro de Permissão (Windows)
```bash
# Executar como administrador ou usar:
npm install --force
```

### Erro de Módulos Não Encontrados
```bash
# Limpar cache e reinstalar
rm -rf node_modules package-lock.json
npm install
```

### Erro de Typescript
```bash
# Instalar tipos
npm install -D @types/node
```

---

## 📞 Recursos Úteis

- **React Docs**: https://react.dev/
- **Vite Docs**: https://vitejs.dev/
- **Tailwind Docs**: https://tailwindcss.com/
- **TypeScript Docs**: https://www.typescriptlang.org/

**🎉 Com isso você terá tudo necessário para rodar o Hidden Hydra independentemente!**