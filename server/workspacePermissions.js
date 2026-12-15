// Permissions des espaces partagés : une seule table à lire et à modifier.
// Les routes listées ici sont contrôlées avant d'atteindre leur handler.

export const WORKSPACE_PERMISSIONS = {
  // Connecter, remplacer ou retirer un compte de l'équipe.
  manageChannels: ["Owner", "Admin"],
  // Agir avec les comptes de l'équipe (fichiers, designs, réponses).
  useChannels: ["Owner", "Admin", "Editor"],
  // Créer et gérer les publications. Les Editors passent toujours par la validation.
  publish: ["Owner", "Admin", "Editor"],
};

// Rôles autorisés à approuver les publications des Editors et à publier directement.
export const APPROVER_ROLES = ["Owner", "Admin"];

const CHANNELS = [
  "tiktok", "pinterest", "youtube", "googledrive", "googlephotos", "canva",
  "dropbox", "instagram", "threads", "facebook", "linkedin", "x", "bluesky", "mastodon",
];

const routes = {
  manageChannels: [
    ...CHANNELS.flatMap((name) => [
      `POST /api/${name}/auth/url`,
      `POST /api/${name}/auth/callback`,
      `DELETE /api/${name}/disconnect`,
    ]),
    "POST /api/pinterest/auth/token",
    "POST /api/bluesky/connect",
  ],
  useChannels: [
    "POST /api/youtube/comments/reply",
    "GET /api/googledrive/files",
    "POST /api/googledrive/upload",
    "POST /api/googlephotos/picker/session",
    "POST /api/googlephotos/picker/download",
    "DELETE /api/googlephotos/picker/session",
    "POST /api/canva/designs",
    "POST /api/canva/export",
    "GET /api/dropbox/files",
    "GET /api/dropbox/temporary-link",
    "POST /api/dropbox/upload",
  ],
  publish: [
    "POST /api/tiktok/publish",
    "POST /api/tiktok/publish_url",
    "POST /api/tiktok/publish/photos",
    "POST /api/youtube/publish",
  ],
};

const ROUTE_PERMISSIONS = new Map(
  Object.entries(routes).flatMap(([permission, keys]) => keys.map((key) => [key, permission]))
);

export function workspaceRoutePermission(method, pathname) {
  return ROUTE_PERMISSIONS.get(`${method} ${pathname}`) || null;
}

// Toute route qui lit ou écrit des données d'un espace doit être reconnue ici,
// sinon elle retombe silencieusement sur l'espace personnel.
export function isWorkspaceScopedPath(pathname) {
  return (
    /^\/api\/(posts|tags|groups|saved-replies|ideas)(\/|$)/.test(pathname) ||
    new RegExp(`^/api/(${CHANNELS.join("|")})(/|$)`).test(pathname) ||
    /(?:oauth|connect|disconnect|social-account|channels?)/i.test(pathname)
  );
}
