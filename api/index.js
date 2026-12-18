const express = require('express');
const axios = require('axios');
const cheerio = require('cheerio');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;

// Optional outbound proxy (e.g. residential HTTP proxy URL in HTTPS_PROXY)
// so datacenter egress can be replaced by a residential exit IP.
const proxyUrl = process.env.HTTPS_PROXY || process.env.https_proxy || "";
if (proxyUrl) {
    try {
        const { HttpsProxyAgent } = require("https-proxy-agent");
        const agent = new HttpsProxyAgent(proxyUrl);
        axios.defaults.httpsAgent = agent;
        axios.defaults.httpAgent = agent;
        axios.defaults.proxy = false;
        console.log("[proxy] outbound proxy enabled");
    } catch (e) {
        console.error("[proxy] https-proxy-agent unavailable:", e.message);
    }
}

// Webshare rotation: fetch the account proxy list via API and pick a
// random exit per outbound request (blocked exits are skipped on the next
// call). A static HTTPS_PROXY above takes precedence when set.
let _wsCache = { at: 0, agents: [] };
async function _webshareAgents() {
    const key = process.env.WEBSHARE_API_KEY || "";
    if (!key) return [];
    const now = Date.now();
    if (_wsCache.agents.length && now - _wsCache.at < 600000) return _wsCache.agents;
    let HttpsProxyAgent;
    try { ({ HttpsProxyAgent } = require("https-proxy-agent")); } catch { return []; }
    const agents = [];
    for (const endpoint of [
        "https://proxy.webshare.io/api/v2/proxy/residential/list/",
        "https://proxy.webshare.io/api/v2/proxy/list/",
    ]) {
        try {
            const r = await axios.get(endpoint, {
                params: { mode: "direct", page: 1, page_size: 25 },
                headers: { Authorization: `Token ${key}` },
                timeout: 15000, proxy: false,
            });
            const results = (r.data && r.data.results) || [];
            for (const item of results) {
                if (item.valid === false) continue;
                const host = item.proxy_address, port = item.port;
                if (!host || !port) continue;
                const auth = item.username ? `${encodeURIComponent(item.username)}:${encodeURIComponent(item.password || "")}@` : "";
                agents.push(new HttpsProxyAgent(`http://${auth}${host}:${port}`));
            }
            if (agents.length) break;
        } catch (e) {
            console.error("[webshare] list fetch failed:", e.response?.status || e.message);
        }
    }
    if (agents.length) _wsCache = { at: now, agents };
    return agents;
}

// --- SSRF guard -----------------------------------------------------------
// Literal-IP / intranet-hostname blocking for every outbound fetch. User-
// supplied page URLs additionally must belong to a configured base host
// (validateAllowedUrl below). DNS-rebinding to a private address via a
// public hostname remains a residual risk (no DNS pinning), documented in
// the audit report.
function isPrivateIpLiteral(hostname) {
    const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
    const v4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4) {
        const [a, b] = [Number(v4[1]), Number(v4[2])];
        return a === 0 || a === 10 || a === 127 || (a === 169 && b === 254)
            || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
            || (a === 100 && b >= 64 && b <= 127) || a >= 224;
    }
    if (h === '::1' || h === '::') return true;
    if (h.startsWith('fe8') || h.startsWith('fe9') || h.startsWith('fea') || h.startsWith('feb')) return true; // fe80::/10
    if (h.startsWith('fc') || h.startsWith('fd')) return true; // fc00::/7 unique-local
    const mapped = h.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
    if (mapped) return isPrivateIpLiteral(mapped[1]);
    return false;
}
function isBlockedHost(hostname) {
    const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (!h || h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local')
        || h.endsWith('.internal') || h.endsWith('.lan') || h.endsWith('.home')
        || h.endsWith('.corp') || h.endsWith('.intranet')) return true;
    if (isPrivateIpLiteral(h)) return true;
    if (!h.includes('.') && !h.includes(':')) return true; // single-label intranet host
    return false;
}
function assertSafeFetchUrl(rawUrl) {
    let u;
    try { u = new URL(rawUrl); } catch { const e = new Error('invalid URL'); e.status = 400; throw e; }
    if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) {
        const e = new Error('URL must be http(s) without embedded credentials'); e.status = 400; throw e;
    }
    if (isBlockedHost(u.hostname)) {
        const e = new Error('URL host is blocked (private/local destination)'); e.status = 400; throw e;
    }
    return u;
}

async function proxiedGet(url, opts = {}) {
    assertSafeFetchUrl(url);
    const o = { timeout: 20000, ...opts };
    if (!proxyUrl) {
        const agents = await _webshareAgents().catch(() => []);
        if (agents.length) {
            const agent = agents[Math.floor(Math.random() * agents.length)];
            return axios.get(url, { ...o, httpsAgent: agent, httpAgent: agent, proxy: false });
        }
    }
    return axios.get(url, o);
}

app.use(express.json({ limit: '100kb' }));

// Target Domain Configurations
const ANIMESALT_BASE = (process.env.ANIMESALT_BASE || "https://animesalt.cx").replace(/\/$/, "");
const TOONSTREAM_BASE = (process.env.TOONSTREAM_BASE || "https://toonstream.vip").replace(/\/$/, "");
const TMDB_API_KEY = process.env.TMDB_API_KEY || "";

// --- Authentication (optional key, recommended in production) + rate limit
// Set FETCHSTREAM_API_KEY (and the same key in the nexthour-automation
// FETCHSTREAM_API_KEY setting) to require X-API-Key / Bearer on all routes
// except /health and /. Unset keeps the historic open behaviour but the
// rate limiter below still applies.
const FETCHSTREAM_API_KEY = process.env.FETCHSTREAM_API_KEY || "";
function safeEqual(a, b) {
    const ba = Buffer.from(String(a || "")), bb = Buffer.from(String(b || ""));
    return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}
app.use((req, res, next) => {
    if (req.path === '/health' || req.path === '/') return next();
    if (FETCHSTREAM_API_KEY) {
        const given = req.headers['x-api-key'] || String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
        if (!safeEqual(given, FETCHSTREAM_API_KEY)) return res.status(401).json({ error: 'unauthorized' });
    }
    return next();
});
const RATE_MAX = Math.max(1, Number(process.env.RATE_LIMIT_MAX_PER_MIN) || 60);
const rateBuckets = new Map();
app.use((req, res, next) => {
    if (req.path === '/health' || req.path === '/') return next();
    const ip = req.ip || (req.socket && req.socket.remoteAddress) || 'unknown';
    const now = Date.now();
    if (rateBuckets.size > 5000) {
        for (const [k, v] of rateBuckets) if (now - v.start >= 60000) rateBuckets.delete(k);
    }
    let b = rateBuckets.get(ip);
    if (!b || now - b.start >= 60000) { b = { start: now, count: 0 }; rateBuckets.set(ip, b); }
    b.count++;
    if (b.count > RATE_MAX) {
        res.setHeader('Retry-After', String(Math.max(1, Math.ceil((b.start + 60000 - now) / 1000))));
        return res.status(429).json({ error: 'rate limit exceeded' });
    }
    return next();
});

// User-supplied page URLs must belong to the configured source base:
function validateAllowedUrl(rawUrl, base) {
    try {
        const u = new URL(rawUrl);
        const b = new URL(base);
        if (u.protocol !== b.protocol || u.username || u.password) return null;
        if (u.hostname.toLowerCase() !== b.hostname.toLowerCase()) return null;
        const expectedPort = b.port || (b.protocol === 'https:' ? '443' : '80');
        if ((u.port || expectedPort) !== expectedPort) return null;
        return u.href;
    } catch { return null; }
}

// Global Request Headers Generator
const getHeaders = (refererUrl) => ({
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
    'Accept-Language': 'en-US,en;q=0.9',
    'sec-ch-ua': '"Chromium";v="137", "Google Chrome";v="137", "Not/A)Brand";v="99"',
    'sec-ch-ua-mobile': '?0',
    'sec-ch-ua-platform': '"Windows"',
    'Referer': refererUrl || 'https://google.com'
});

// Clean URL Sanitizer (Preserves exact URL structure, colons, accents, and ensures trailing slash)
const fixUrl = (url) => {
    if (!url) return url;
    let cleanUrl = url.trim();

    // Ensure trailing slash for page routes if missing
    if (!cleanUrl.endsWith('/') && !cleanUrl.includes('?')) {
        cleanUrl += '/';
    }
    return cleanUrl;
};

// Helper function to handle external API / Scraper errors gracefully
const handleScraperError = (res, err, contextMessage) => {
    const statusCode = err.response ? err.response.status : 500;
    let message = contextMessage;

    if (statusCode === 404) {
        message = "Target resource or page not found";
    } else if (statusCode === 403) {
        message = "Access blocked by target server (Cloudflare / WAF)";
    }

    return res.status(statusCode).json({
        error: message,
        upstream_status: statusCode,
        // Never echo upstream URLs that may carry api_key/token query params.
        details: String(err.message || '').replace(/([?&](?:api_key|token|key|ui|session)=)[^&\s'"]+/gi, '$1***').slice(0, 300)
    });
};

// Helper to determine if link is a movie or series
const detectType = (link, classText) => {
    if (link && link.includes('/movies/')) return 'movie';
    if (classText && classText.includes('type-movies')) return 'movie';
    return 'series';
};

// ==========================================
// 1. EXTRACTOR HELPER LOGICS & BYPASSER
// ==========================================

const searchAnimeSalt = async (query) => {
    try {
        const { data } = await proxiedGet(`${ANIMESALT_BASE}/?s=${encodeURIComponent(query)}`, { 
            headers: getHeaders(ANIMESALT_BASE),
            maxRedirects: 5
        });
        const $ = cheerio.load(data);
        const results = [];
        $('ul.post-lst li').each((index, element) => {
            const classText = $(element).attr('class') || '';
            const title = $(element).find('h2.entry-title').text().trim();
            let link = $(element).find('a.lnk-blk').attr('href');
            let image = $(element).find('img').attr('data-src') || $(element).find('img').attr('src');

            if (image && image.startsWith('//')) image = 'https:' + image;
            if (link) {
                if (!link.startsWith('http')) link = `${ANIMESALT_BASE}${link}`;
                link = fixUrl(link);
            }

            const type = detectType(link, classText);

            if (title && link) {
                results.push({ title, link, image, type, source: 'AnimeSalt' });
            }
        });
        return results;
    } catch (e) { console.error('[animesalt] search failed:', e.response?.status || e.message); return []; }
};

const searchToonStream = async (query) => {
    try {
        const { data } = await proxiedGet(`${TOONSTREAM_BASE}/s?q=${encodeURIComponent(query)}`, { 
            headers: getHeaders(TOONSTREAM_BASE),
            maxRedirects: 5
        });
        const $ = cheerio.load(data);
        const results = [];
        $('ul.post-lst li').each((index, element) => {
            const classText = $(element).attr('class') || '';
            const title = $(element).find('h2.entry-title').text().trim();
            let link = $(element).find('a.lnk-blk').attr('href');
            let image = $(element).find('img').attr('data-src') || $(element).find('img').attr('src');

            if (image && image.startsWith('//')) image = 'https:' + image;
            if (link) {
                if (!link.startsWith('http')) {
                    link = `${TOONSTREAM_BASE}${link.startsWith('/') ? '' : '/'}${link}`;
                }
                link = fixUrl(link);
            }

            const type = detectType(link, classText);

            if (title && link) {
                results.push({ title, link, image, type, source: 'ToonStream' });
            }
        });
        return results;
    } catch { return []; }
};

// Automatic Resolver for Embed Players
const resolveEmbedUrl = async (embedUrl) => {
    try {
        const { data } = await proxiedGet(embedUrl, { 
            headers: getHeaders(TOONSTREAM_BASE),
            timeout: 3000,
            maxRedirects: 5 
        });
        const $ = cheerio.load(data);
        
        const nestedIframe = $('iframe').attr('src') || $('iframe').attr('data-src');
        if (nestedIframe) {
            return nestedIframe;
        }

        let directVideoUrl = null;
        $('script').each((i, el) => {
            const scriptContent = $(el).html();
            if (scriptContent) {
                const m3u8Match = scriptContent.match(/(https?:\/\/[^\s"'`]+\.m3u8[^\s"'`]*)/i);
                const mp4Match = scriptContent.match(/(https?:\/\/[^\s"'`]+\.mp4[^\s"'`]*)/i);
                
                if (m3u8Match) {
                    directVideoUrl = m3u8Match[1].replace(/\\/g, '');
                } else if (mp4Match) {
                    directVideoUrl = mp4Match[1].replace(/\\/g, '');
                }
            }
        });

        return directVideoUrl || embedUrl;
    } catch (err) {
        return embedUrl;
    }
};

// ==========================================
// 2. EXPRESS ROUTES / ENDPOINTS
// ==========================================

// HOME STATUS ENDPOINT
app.get('/health', (req, res) => {
    res.json({ ok: true, service: 'fetchstream', sources: ["AnimeSalt", "ToonStream"] });
});
app.get('/', (req, res) => {
    res.json({
        status: "Active",
        message: "FetchStream Scraper API is running.",
        sources: [ "AnimeSalt", "ToonStream" ]
    });
});

// A. COMBINED SEARCH (Queries both platforms parallelly with type detection)
app.get('/search', async (req, res) => {
    const query = req.query.q;
    if (!query) return res.status(400).json({ error: "Query parameter 'q' is required" });

    const [saltResults, toonResults] = await Promise.all([
        searchAnimeSalt(query),
        searchToonStream(query)
    ]);

    res.json({
        query,
        total: saltResults.length + toonResults.length,
        results: [...saltResults, ...toonResults]
    });
});

// B. DEDICATED ANIME SALT ENDPOINTS
app.get('/animesalt/search', async (req, res) => {
    const query = req.query.q;
    if (!query) return res.status(400).json({ error: "Query 'q' is required" });
    const results = await searchAnimeSalt(query);
    res.json({ source: "AnimeSalt", results });
});

app.get('/animesalt/episodes', async (req, res) => {
    const rawUrl = req.query.url;
    if (!rawUrl) return res.status(400).json({ error: "URL is required" });

    const pageUrl = validateAllowedUrl(fixUrl(rawUrl), ANIMESALT_BASE);
    if (!pageUrl) return res.status(400).json({ error: "URL must belong to the configured AnimeSalt base" });

    try {
        const { data } = await proxiedGet(pageUrl, { 
            headers: getHeaders(ANIMESALT_BASE),
            maxRedirects: 5 
        });
        const $ = cheerio.load(data);
        const episodes = [];
        const seasons = [];

        $('.season-btn').each((i, el) => {
            const name = $(el).text().trim();
            const seasonNum = $(el).attr('data-season');
            const postId = $(el).attr('data-post');
            if (seasonNum && postId) seasons.push({ name, seasonNum, postId });
        });

        $('#episode_by_temp li').each((i, element) => {
            const epNum = $(element).find('.num-epi').text().trim();
            const title = $(element).find('h2.entry-title').text().trim();
            let link = $(element).find('a.lnk-blk').attr('href');
            
            if (link) {
                if (!link.startsWith('http')) link = `${ANIMESALT_BASE}${link}`;
                link = fixUrl(link);
            }

            let image = $(element).find('img').attr('data-src') || $(element).find('img').attr('src');
            if (image && image.startsWith('//')) image = 'https:' + image;

            if (link) episodes.push({ 
                epNum: epNum || (i + 1).toString(), 
                title, 
                link,
                image: image || null
            });
        });

        res.json({ seasons, episodes });
    } catch (err) {
        handleScraperError(res, err, "Failed to load episodes from AnimeSalt");
    }
});

app.get('/animesalt/streams', async (req, res) => {
    const rawUrl = req.query.url;
    if (!rawUrl) return res.status(400).json({ error: "URL is required" });

    const epUrl = validateAllowedUrl(fixUrl(rawUrl), ANIMESALT_BASE);
    if (!epUrl) return res.status(400).json({ error: "URL must belong to the configured AnimeSalt base" });

    try {
        const { data } = await proxiedGet(epUrl, { 
            headers: getHeaders(ANIMESALT_BASE),
            maxRedirects: 5 
        });
        const $ = cheerio.load(data);
        const streamSources = [];
        const downloadSources = [];

        // 1. Scrape metadata & Poster/Backdrop
        const title = $('h1').text().trim();
        let poster = $('.post-thumbnail img').attr('src') || $('.post-thumbnail img').attr('data-src') || $('.bd img[src*="tmdb.org"]').attr('src') || $('.bd img').first().attr('src');
        let backdrop = $('.bghd img.TPostBg').attr('src') || $('.bghd img').attr('src') || $('.bghd img').attr('data-src');

        if (poster && poster.startsWith('//')) poster = `https:${poster}`;
        if (backdrop && backdrop.startsWith('//')) backdrop = `https:${backdrop}`;

        // 2. Scrape Streaming Players
        $('#aa-options iframe').each((index, element) => {
            const src = $(element).attr('src') || $(element).attr('data-src');
            if (!src) return;

            if (src.includes('?data=')) {
                try {
                    const urlObj = new URL(src);
                    const base64Data = urlObj.searchParams.get('data');
                    if (base64Data) {
                        const decodedJson = Buffer.from(base64Data, 'base64').toString('utf-8');
                        const parsedStreams = JSON.parse(decodedJson);
                        parsedStreams.forEach(stream => {
                            streamSources.push({ server: 'Abyss (Multi-Lang)', language: stream.language, link: stream.link });
                        });
                    }
                } catch {}
            } else {
                let serverName = 'Server';
                if (src.includes('as-cdn')) serverName = 'playX';
                streamSources.push({ server: serverName, language: 'Default', link: src });
            }
        });

        // 3. Scrape Download Table
        $('#mdl-download .download-links table tbody tr').each((i, el) => {
            const server = $(el).find('td').first().text().replace(/#\d+\s*/g, '').trim(); 
            const lang = $(el).find('td:nth-child(2)').text().trim(); 
            const quality = $(el).find('td:nth-child(3)').text().trim(); 
            let link = $(el).find('a').attr('href');

            if (link) {
                if (link.startsWith('/')) link = `${ANIMESALT_BASE}${link}`;
                downloadSources.push({
                    server: server || 'Download',
                    language: lang || 'Default',
                    quality: quality || 'HD',
                    link: fixUrl(link)
                });
            }
        });

        res.json({ 
            title: title || null,
            poster_image: poster || null,
            thumbnail_image: backdrop || null,
            streams: streamSources,
            downloads: downloadSources
        });
    } catch (err) {
        handleScraperError(res, err, "Failed to load streams from AnimeSalt");
    }
});

// C. DEDICATED TOON STREAM ENDPOINTS
app.get('/toonstream/search', async (req, res) => {
    const query = req.query.q;
    if (!query) return res.status(400).json({ error: "Query 'q' is required" });
    const results = await searchToonStream(query);
    res.json({ source: "ToonStream", results });
});

app.get('/toonstream/episodes', async (req, res) => {
    const rawUrl = req.query.url;
    if (!rawUrl) return res.status(400).json({ error: "URL is required" });

    const pageUrl = validateAllowedUrl(fixUrl(rawUrl), TOONSTREAM_BASE);
    if (!pageUrl) return res.status(400).json({ error: "URL must belong to the configured ToonStream base" });

    try {
        const { data } = await proxiedGet(pageUrl, { 
            headers: getHeaders(TOONSTREAM_BASE),
            maxRedirects: 5 
        });
        const $ = cheerio.load(data);
        const episodes = [];
        const seasons = [];

        $('.season-btn').each((i, el) => {
            const name = $(el).text().trim();
            const seasonNum = $(el).attr('data-season');
            const url = $(el).attr('data-url');
            if (seasonNum) seasons.push({ name, seasonNum, ajaxUrl: url });
        });

        $('#episode_by_temp li').each((i, element) => {
            const epNum = $(element).find('.num-epi').text().trim();
            const title = $(element).find('h5.entry-title1').text().trim();
            let link = $(element).find('a.lnk-blk').attr('href');
            
            if (link) {
                if (!link.startsWith('http')) {
                    link = `${TOONSTREAM_BASE}${link.startsWith('/') ? '' : '/'}${link}`;
                }
                link = fixUrl(link);
            }

            let image = $(element).find('img').attr('data-src') || $(element).find('img').attr('src');
            if (image && image.startsWith('//')) image = 'https:' + image;

            if (link) episodes.push({ 
                epNum: epNum || (i + 1).toString(), 
                title, 
                link,
                image: image || null
            });
        });

        res.json({ seasons, episodes });
    } catch (err) {
        handleScraperError(res, err, "Failed to load episodes from ToonStream");
    }
});

app.get('/toonstream/streams', async (req, res) => {
    const rawUrl = req.query.url;
    if (!rawUrl) return res.status(400).json({ error: "URL is required" });

    const epUrl = validateAllowedUrl(fixUrl(rawUrl), TOONSTREAM_BASE);
    if (!epUrl) return res.status(400).json({ error: "URL must belong to the configured ToonStream base" });

    try {
        const { data } = await proxiedGet(epUrl, { 
            headers: getHeaders(TOONSTREAM_BASE),
            maxRedirects: 5 
        });
        const $ = cheerio.load(data);
        const rawStreams = [];
        const downloadSources = [];

        // 1. Metadata Extraction
        const title = $('h1.entry-title').text().trim();
        let poster = $('.post-thumbnail img').attr('src') || $('.post-thumbnail img').attr('data-src');
        let backdrop = $('.bghd img.TPostBg').attr('src') || $('.bghd img').attr('src') || $('.bghd img').attr('data-src');

        if (poster && poster.startsWith('/')) poster = `${TOONSTREAM_BASE}${poster}`;
        if (backdrop && backdrop.startsWith('/')) backdrop = `${TOONSTREAM_BASE}${backdrop}`;
        if (backdrop && backdrop.startsWith('//')) backdrop = `https:${backdrop}`;
        if (poster && poster.startsWith('//')) poster = `https:${poster}`;

        // 2. Map server buttons to options
        const serverMap = {};
        $('.video-options .aa-tbs-video li').each((i, el) => {
            const optionId = $(el).find('a.btn').attr('href');
            const serverName = $(el).find('.server').text().trim() || `Server ${i + 1}`;
            if (optionId) {
                serverMap[optionId.replace('#', '')] = serverName;
            }
        });

        // 3. Parse Raw Embed links
        $('.video-player .video').each((i, el) => {
            const id = $(el).attr('id');
            let src = $(el).find('iframe').attr('src') || $(el).find('iframe').attr('data-src');
            if (!src || src === 'about:blank') return;

            if (src && src.startsWith('/')) {
                src = `${TOONSTREAM_BASE}${src}`;
            }

            const serverName = serverMap[id] || `Server ${i + 1}`;
            rawStreams.push({ serverName, link: src });
        });

        // 4. Resolve embeds
        const resolvedStreams = await Promise.all(
            rawStreams.map(async (stream) => {
                if (stream.link.includes('/embed/')) {
                    const bypassedLink = await resolveEmbedUrl(stream.link);
                    return {
                        server: stream.serverName,
                        link: bypassedLink,
                        is_bypassed: bypassedLink !== stream.link
                    };
                }
                return {
                    server: stream.serverName,
                    link: stream.link,
                    is_bypassed: false
                };
            })
        );

        // 5. Parse Downloads
        $('.cyber-modal .links-list .link-row').each((i, el) => {
            const serverName = $(el).find('.server-name').text().trim();
            const downloadLink = $(el).find('a.download-btn').attr('href');
            if (downloadLink) {
                downloadSources.push({
                    server: serverName || `Mirror ${i + 1}`,
                    link: downloadLink
                });
            }
        });

        res.json({
            title: title || null,
            poster_image: poster || null,
            thumbnail_image: backdrop || null,
            streams: resolvedStreams,
            downloads: downloadSources
        });
    } catch (err) {
        handleScraperError(res, err, "Failed to load streams from ToonStream");
    }
});

// D. TMDb OFFICIAL METADATA & EPISODE THUMBNAIL SERVICE
app.get('/tmdb/episode-thumbnail', async (req, res) => {
    const { title, season, episode } = req.query;
    if (!title || !season || !episode) {
        return res.status(400).json({ error: "Query parameters 'title', 'season', and 'episode' are required." });
    }
    if (!/^\d+$/.test(String(season)) || !/^\d+$/.test(String(episode))
        || Number(season) > 1000 || Number(episode) < 1 || Number(episode) > 10000) {
        return res.status(400).json({ error: "Query parameters 'season' and 'episode' must be valid episode numbers." });
    }
    if (!TMDB_API_KEY) {
        return res.status(503).json({ error: "TMDB_API_KEY is not configured on this service." });
    }

    try {
        const searchUrl = `https://api.themoviedb.org/3/search/tv?api_key=${TMDB_API_KEY}&query=${encodeURIComponent(title)}`;
        const searchRes = await proxiedGet(searchUrl);
        const tvShow = searchRes.data.results[0];

        if (!tvShow) {
            return res.status(404).json({ error: `No show found on TMDB matching '${title}'` });
        }

        const tvId = tvShow.id;

        const epUrl = `https://api.themoviedb.org/3/tv/${encodeURIComponent(tvId)}/season/${Number(season)}/episode/${Number(episode)}?api_key=${TMDB_API_KEY}`;
        const epRes = await proxiedGet(epUrl);
        const epData = epRes.data;

        if (epData && epData.still_path) {
            res.json({
                found: true,
                tv_id: tvId,
                show_title: tvShow.name,
                episode_name: epData.name || `Episode ${episode}`,
                overview: epData.overview || "",
                air_date: epData.air_date || null,
                thumbnails: {
                    w500: `https://image.tmdb.org/t/p/w500${epData.still_path}`,
                    w780: `https://image.tmdb.org/t/p/w780${epData.still_path}`,
                    original: `https://image.tmdb.org/t/p/original${epData.still_path}`
                }
            });
        } else {
            res.status(404).json({ error: "Episode found on TMDB, but no screenshot (still_path) exists for it." });
        }

    } catch (err) {
        handleScraperError(res, err, "Failed to query TMDB API");
    }
});

// Listen Port
if (process.env.NODE_ENV !== 'production') {
    app.listen(PORT, () => console.log(`Server listening on port ${PORT}`));
}

module.exports = app;
