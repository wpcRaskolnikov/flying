const releasesApi = "https://api.github.com/repos/wpcRaskolnikov/flying/releases/latest";
const releasesPage = "https://github.com/wpcRaskolnikov/flying/releases/tag/";

function versionParts(version: string) {
  const match = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.exec(version);
  return match?.slice(1).map(Number);
}

export async function getAndroidUpdateUrl(currentVersion: string): Promise<string | null> {
  const current = versionParts(currentVersion);
  if (!current) throw new Error("Could not read the installed app version.");

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);
  try {
    const response = await fetch(releasesApi, {
      headers: { Accept: "application/vnd.github+json" },
      signal: controller.signal,
    });
    const rateLimited = response.status === 429 ||
      (response.status === 403 && response.headers.get("x-ratelimit-remaining") === "0");
    if (rateLimited) {
      throw new Error("GitHub update checks are temporarily rate-limited. Try again later.");
    }
    if (!response.ok) throw new Error(`GitHub returned HTTP ${response.status}.`);

    const release = await response.json() as {
      tag_name?: string;
      assets?: { name: string; state: string }[];
    };
    const tag = release.tag_name;
    const latest = tag?.startsWith("app-v") && versionParts(tag.slice(5));
    if (!latest) throw new Error("GitHub's latest release is not a stable Flying app release.");

    const difference = latest.findIndex((part, index) => part !== current[index]);
    if (difference === -1 || latest[difference] < current[difference]) return null;

    if (!release.assets?.some(({ name, state }) => state === "uploaded" && name.endsWith(".apk"))) {
      throw new Error("A newer release is available, but its Android APK has not been published yet.");
    }
    return `${releasesPage}${tag}`;
  } finally {
    clearTimeout(timeout);
  }
}
