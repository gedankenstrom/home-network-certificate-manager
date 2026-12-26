/// <reference types="vite/client" />
/// <reference types="vite/client" />

interface ImportMetaEnv {
  readonly VITE_MANAGED_DOMAIN_SUFFIX: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
