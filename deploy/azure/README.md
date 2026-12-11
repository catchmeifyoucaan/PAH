# Open·kritt on the Azure VM

Run the production stack directly on the Ubuntu VM with Docker Compose. Coder is not part of the production runtime. Box stays an optional ChatGPT/browser connection; the Open·kritt Settings integration uses its own OAuth grant.

The provider-neutral production Compose stack currently lives in `deploy/ionos/`. It uses pinned images, Caddy HTTPS and Basic Auth, private PostgreSQL and executor-view networks, and a persistent engine worker. The directory name is historical; the Compose file does not depend on IONOS services.

## VM preparation

- Use the VM's persistent managed OS disk, expanded to **128 GiB**. The engine pauses scans below **20 GiB free**, and Docker images plus scan workspaces also use this filesystem.
- Keep the public IP static. Point `pah.surpriseme.icu` to it with one DNS A record; leave existing mail records unchanged.
- In the Azure network security group, allow TCP 80/443 publicly and SSH only from your IP. Do not publish PostgreSQL, backend, executor-view, or Coder ports.
- Install Docker Engine and the Docker Compose plugin on Ubuntu 24.04. Keep Docker's data root on the persistent OS disk.

## Deploy

Copy the repository to `/opt/open-kritt`, create the `.data` directories used by Compose, and create `/opt/open-kritt/.env.production` from `deploy/ionos/env.production.example`. Generate unique values for PostgreSQL, Caddy Basic Auth, executor-view, and `OPEN_KRITT_BOX_VAULT_KEY`; keep that file root-owned with mode `0600`.

From `/opt/open-kritt`, build the browser/recon runner image, then start the stack:

```bash
docker compose --env-file .env.production -f deploy/ionos/docker-compose.production.yml --profile image-build build web-runner-image
docker compose --env-file .env.production -f deploy/ionos/docker-compose.production.yml up -d --build
```

The frontend and API are served through Caddy at `https://pah.surpriseme.icu`. PostgreSQL and executor-view remain on private Docker networks. Once the UI is reachable, connect Box from Settings; Box credentials are stored encrypted by Open·kritt. Live scans continue using Playwright until the Box scope gate is proven and enabled.

Keep the engine at one active scan initially. Confirm container restart recovery and configure an off-VM backup before using it as the only copy of scan data.
