const RELEASES_API = "https://api.github.com/repos/wpcRaskolnikov/flying/releases/latest";
const RELEASES_PAGE = "https://github.com/wpcRaskolnikov/flying/releases/tag/";
const APP_TAG_PREFIX = "app-v";

type Version = [number, number, number];

type GitHubRelease = {
  tag_name?: string;
  assets?: { name: string; state: string }[];
};

function parseVersion(value: string): Version | null {
  const match = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.exec(value);
  if (!match) return null;

  const version: Version = [Number(match[1]), Number(match[2]), Number(match[3])];
  return version.every(Number.isSafeInteger) ? version : null;
}

function isNewerVersion(latest: Version, current: Version): boolean {
  for (let i = 0; i < latest.length; i++) {
    if (latest[i] !== current[i]) return latest[i] > current[i];
  }
  return false;
}

async function fetchLatestRelease(): Promise<GitHubRelease> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15_000);

  try {
    const response = await fetch(RELEASES_API, {
      headers: { Accept: "application/vnd.github+json" },
      signal: controller.signal,
    });
    if (!response.ok) throw new Error(`GitHub returned HTTP ${response.status}.`);
    return (await response.json()) as GitHubRelease;
  } finally {
    clearTimeout(timeout);
  }
}

export async function getAndroidUpdateUrl(currentVersion: string): Promise<string | null> {
  const current = parseVersion(currentVersion);
  if (!current) throw new Error("Could not read the installed app version.");

  const release = await fetchLatestRelease();
  const tag = release.tag_name ?? "";
  const latest = tag.startsWith(APP_TAG_PREFIX) ? parseVersion(tag.slice(APP_TAG_PREFIX.length)) : null;
  if (!latest) throw new Error("GitHub's latest release is not a stable Flying app release.");

  if (!isNewerVersion(latest, current)) return null;

  if (!release.assets?.some(({ name, state }) => state === "uploaded" && name.endsWith(".apk"))) {
    throw new Error("A newer release is available, but its Android APK has not been published yet.");
  }
  return `${RELEASES_PAGE}${tag}`;
}
