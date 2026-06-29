import { createClient } from "redis";

interface Bucket {
  count: number;
  resetAt: number;
}

const store = new Map<string, Bucket>();
const MAX_ATTEMPTS = 10;
const WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const WINDOW_SECS = WINDOW_MS / 1000;
const REDIS_URL = process.env.REDIS_URL;

type RedisClient = ReturnType<typeof createClient>;

let redisClientPromise: Promise<RedisClient> | null = null;

async function redisClient(): Promise<RedisClient | null> {
  if (!REDIS_URL) return null;
  if (!redisClientPromise) {
    const client = createClient({ url: REDIS_URL });
    client.on("error", (error) => {
      console.error("Redis rate-limit client error", error);
    });
    redisClientPromise = client.connect().then(() => client);
  }

  try {
    return await redisClientPromise;
  } catch (error) {
    console.error("Redis rate-limit unavailable; falling back to local memory", error);
    redisClientPromise = null;
    return null;
  }
}

export async function checkRateLimit(ip: string): Promise<{ allowed: boolean; retryAfterSecs: number }> {
  const redis = await redisClient();
  if (redis) {
    const key = `rulescan:login:${Buffer.from(ip).toString("base64url")}`;
    const count = await redis.incr(key);
    if (count === 1) {
      await redis.expire(key, WINDOW_SECS);
    }
    const ttl = await redis.ttl(key);
    if (count > MAX_ATTEMPTS) {
      return { allowed: false, retryAfterSecs: Math.max(ttl, 1) };
    }
    return { allowed: true, retryAfterSecs: 0 };
  }

  const now = Date.now();
  const bucket = store.get(ip);

  if (!bucket || now >= bucket.resetAt) {
    store.set(ip, { count: 1, resetAt: now + WINDOW_MS });
    return { allowed: true, retryAfterSecs: 0 };
  }

  if (bucket.count >= MAX_ATTEMPTS) {
    return { allowed: false, retryAfterSecs: Math.ceil((bucket.resetAt - now) / 1000) };
  }

  bucket.count++;
  return { allowed: true, retryAfterSecs: 0 };
}

export async function resetRateLimit(ip: string) {
  const redis = await redisClient();
  if (redis) {
    await redis.del(`rulescan:login:${Buffer.from(ip).toString("base64url")}`);
    return;
  }

  store.delete(ip);
}
