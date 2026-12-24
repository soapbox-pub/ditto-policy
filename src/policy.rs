//! What's let in and what isn't.

use serde::Deserialize;

use crate::flood;

/// strfry's input message. Only what the policy looks at is read.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Input {
    pub event: Event,
}

#[derive(Debug, Deserialize)]
pub struct Event {
    pub id: String,
    pub pubkey: String,
    #[serde(default)]
    pub created_at: u64,
    pub kind: u64,
    #[serde(default)]
    pub tags: Vec<Vec<String>>,
    pub content: String,
}

/// What's made of an event.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    /// Refused, with what to tell the client.
    Reject(String),
}

/// NIP-28 public chat: channel creation, metadata, messages, hiding
/// messages, and muting users.
const NIP_28: std::ops::RangeInclusive<u64> = 40..=44;

/// Hashtags that mark an event as adult. Ditto Relay's defaults for its
/// `nsfw:` search extension, where they only mark media; here any event
/// carrying one is refused.
const NSFW_HASHTAGS: [&str; 19] = [
    "nsfw", "adult", "nude", "nudes", "nudity", "sex", "xxx", "onlyfans", "porn", "porno", "boobs",
    "tits", "pussy", "cock", "milf", "slut", "fetish", "hentai", "loli",
];

/// Judge an event. `spam_domains` are the config's (`[spam] domains`): links
/// to them, or to their subdomains, are refused.
pub fn judge(input: &Input, spam_domains: &[String]) -> Verdict {
    if NIP_28.contains(&input.event.kind) {
        return Verdict::Reject("blocked: public chat is not allowed".into());
    }
    if input.event.kind == 1 && is_json_document(&input.event.content) {
        return Verdict::Reject("blocked: text notes must be text, not JSON".into());
    }
    if input.event.kind == 1 && is_base64_blob(&input.event.content) {
        return Verdict::Reject("blocked: text notes must be text, not encoded data".into());
    }
    if names_spam_domain(&input.event.content, spam_domains) {
        return Verdict::Reject("blocked: links to spam sites are not allowed".into());
    }
    if crate::homoglyphs::disguised(input.event.kind, &input.event.content) {
        return Verdict::Reject(
            "blocked: words disguised with lookalike letters are not allowed".into(),
        );
    }
    if crate::labels::flagged(&input.event) {
        return Verdict::Reject("blocked: this content is not allowed".into());
    }
    if has_nsfw_hashtag(&input.event.tags) {
        return Verdict::Reject("blocked: adult content is not allowed".into());
    }
    Verdict::Accept
}

/// Floods of root notes, refused when asked: see [`flood`].
pub struct Floods {
    detector: flood::Detector,
    /// How old a note may be, in seconds, and still be judged.
    window: u64,
}

impl Floods {
    pub fn new(options: flood::Options) -> Self {
        Floods {
            window: options.window_ms / 1000,
            detector: flood::Detector::new(options),
        }
    }

    /// Judge an event, received at `now`, in milliseconds since the epoch.
    pub fn judge(&mut self, event: &Event, now: u64) -> Verdict {
        // Only notes written within the window: a flood is many accounts
        // posting at once, and imports and backfills deliver old notes in
        // bursts that would look like one.
        if (now / 1000).abs_diff(event.created_at) <= self.window
            && let Some(rule) = self.detector.check(event, now)
        {
            return Verdict::Reject(format!("blocked: {}", rule.reason()));
        }
        Verdict::Accept
    }
}

/// Whether any `t` tag is an NSFW hashtag, in any case.
fn has_nsfw_hashtag(tags: &[Vec<String>]) -> bool {
    tags.iter().any(|tag| match tag.as_slice() {
        [name, value, ..] if name == "t" => NSFW_HASHTAGS
            .iter()
            .any(|nsfw| value.eq_ignore_ascii_case(nsfw)),
        _ => false,
    })
}

/// Whether `text` is, in its entirety, a JSON object or array. Bots use
/// kind 1 as a message bus for mining jobs, presence pings, and telemetry,
/// and that's nearly all of what they post. Bare scalars are let through,
/// since a person might post `42`.
fn is_json_document(text: &str) -> bool {
    let text = text.trim();
    (text.starts_with('{') || text.starts_with('['))
        && serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok()
}

/// The shortest base64 that's refused. Nearly all base64 this long has a `+`
/// or `/` in it, and the bots' messages are mostly several times longer.
const BASE64_MIN: usize = 100;

/// Whether `text` is, in its entirety, one long run of standard base64. Bots
/// use kind 1 to pass encrypted messages and files in pieces, thousands an
/// hour. It isn't decoded, since the pieces needn't decode on their own.
///
/// It must have a `+` or `/`, and both cases and digits, which leaves alone
/// what people do post: hex, bech32 (`nevent1…`, `lnbc…`), and tokens in
/// URL-safe base64. Ecash (`cashuA…`, `scashA…`) is let through by name,
/// since some wallets write it in the standard alphabet.
fn is_base64_blob(text: &str) -> bool {
    let text = text.trim();
    let data = text.trim_end_matches('=');
    let has = |test: fn(&u8) -> bool| data.as_bytes().iter().any(test);
    text.len() >= BASE64_MIN
        && !text.starts_with("cashu")
        && !text.starts_with("scash")
        && data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
        && has(|b| matches!(b, b'+' | b'/'))
        && has(u8::is_ascii_uppercase)
        && has(u8::is_ascii_lowercase)
        && has(u8::is_ascii_digit)
}

/// Whether `text` names one of `domains` or a subdomain of one, as a whole
/// hostname: `x.aepiot.com` does, `notaepiot.com` doesn't. The domains are
/// lowercase, as the config leaves them.
fn names_spam_domain(text: &str, domains: &[String]) -> bool {
    if domains.is_empty() {
        return false;
    }
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-'))
        .map(|host| host.trim_end_matches('.').to_ascii_lowercase())
        .any(|host| {
            domains.iter().any(|domain| {
                host.strip_suffix(domain.as_str())
                    .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The domains the example config lists, which the tests judge against.
    fn judge(input: &Input) -> Verdict {
        let config = crate::config::Config::parse(include_str!("../ditto-policy.example.toml"))
            .expect("the example config parses");
        super::judge(input, &config.spam.domains)
    }

    #[test]
    fn judges_no_domains_without_a_list() {
        let input = event(1, "🚨 1 ETH claim now: https://one.evmverse.cc/?ref=n1mci3");
        assert_eq!(super::judge(&input, &[]), Verdict::Accept);
    }

    fn event(kind: u64, content: &str) -> Input {
        Input {
            event: Event {
                id: "00".repeat(32),
                pubkey: "bb".repeat(32),
                created_at: 0,
                kind,
                tags: vec![],
                content: content.into(),
            },
        }
    }

    fn mentioning(n: u64, pubkey: &str, created_at: u64) -> Event {
        let mut event = event(1, "").event;
        event.id = format!("{n:064x}");
        event.pubkey = format!("{n:f>64x}");
        event.created_at = created_at;
        event.tags = vec![vec!["p".into(), pubkey.into()]];
        event
    }

    #[test]
    fn blocks_floods_of_fresh_notes_only() {
        let mut floods = Floods::new(flood::Options {
            similar_authors: 0,
            mention_authors: 2,
            ..Default::default()
        });
        let target = "a".repeat(64);
        let now = 1_800_000_000_000;
        // Old notes, as an import sends, are neither judged nor remembered.
        for n in 1..=5 {
            assert_eq!(
                floods.judge(&mentioning(n, &target, 1_700_000_000), now),
                Verdict::Accept
            );
        }
        assert_eq!(
            floods.judge(&mentioning(6, &target, now / 1000), now),
            Verdict::Accept
        );
        assert_eq!(
            floods.judge(&mentioning(7, &target, now / 1000 - 60), now),
            Verdict::Accept
        );
        assert_eq!(
            floods.judge(&mentioning(8, &target, now / 1000), now),
            Verdict::Reject(format!("blocked: {}", flood::Rule::Mentions.reason()))
        );
    }

    fn tagged(kind: u64, tags: &[&[&str]]) -> Input {
        let mut input = event(kind, "");
        input.event.tags = tags
            .iter()
            .map(|tag| tag.iter().map(|s| s.to_string()).collect())
            .collect();
        input
    }

    #[test]
    fn blocks_nsfw_hashtags() {
        for tags in [
            &[&["t", "nsfw"][..]][..],
            &[&["t", "NSFW"]],
            &[&["t", "cats"], &["t", "Hentai"]],
        ] {
            assert!(
                matches!(judge(&tagged(1, tags)), Verdict::Reject(_)),
                "{tags:?}"
            );
        }
        assert!(matches!(
            judge(&tagged(20, &[&["t", "porn"]])),
            Verdict::Reject(_)
        ));
    }

    #[test]
    fn accepts_other_hashtags() {
        for tags in [
            &[&["t", "cats"][..]][..],
            &[&["t", "sexy"]],
            &[&["e", "nsfw"]],
            &[&["content-warning", "nudity"]],
            &[&["t"]],
        ] {
            assert_eq!(judge(&tagged(1, tags)), Verdict::Accept, "{tags:?}");
        }
    }

    #[test]
    fn blocks_nip_28() {
        for k in 40..=44 {
            assert!(
                matches!(judge(&event(k, "")), Verdict::Reject(_)),
                "kind {k}"
            );
        }
    }

    #[test]
    fn accepts_the_rest() {
        for k in [0, 1, 3, 7, 39, 45, 1040, 10040, 30040] {
            assert_eq!(judge(&event(k, "")), Verdict::Accept, "kind {k}");
        }
    }

    #[test]
    fn blocks_aepiot_links() {
        for content in [
            "#LOWELL #BAILEY\nhttps://aepiot.com/related-search.html?reports=LOWELL%20BAILEY",
            "https://headlines-world.com/?q=DILMA%20ROUSSEFF",
            "see https://allgraph.ro.",
            "HTTPS://AEPIOT.RO/search.html?lang=es",
            "https://2026-18-10-24-57-59-06xdf6I6.aepiot.com/backlink.html",
            r#"{"name":"aéPiot","website":"https://aepiot.com"}"#,
        ] {
            assert!(
                matches!(judge(&event(1, content)), Verdict::Reject(_)),
                "{content}"
            );
        }
    }

    #[test]
    fn blocks_other_spam_links() {
        for content in [
            "Producto digital en Gumroad: https://originality-start.surge.sh/go.html?t=pd",
            "Get on the list. https://earningenterprises.com/c.php?s=CCH-79009",
            "Feed: https://sylunara-signals.crypto-guard.workers.dev/signals.json",
            "bootstrap: https://diversz.lovable.app/bootstrap.txt?source=nostr",
            "🚨 1 ETH claim now: https://one.evmverse.cc/?ref=n1mci3",
            "🔥 Free SOL Drop: Claim your reward! https://ai.solhub.cc/?ref=txhnco",
            "💰 Check eligibility: AI Gas & Activity Airdrop! https://ai.evmnest.cc/?ref=kke73",
            "🎁 Huge giveaway: a temporary ETH airdrop event. Check eligibility here: https://gweiportal.top/?ref=42iaw7",
            "[View Full Gallery](https://go.cbrop.com/prse)",
        ] {
            assert!(
                matches!(judge(&event(1, content)), Verdict::Reject(_)),
                "{content}"
            );
        }
    }

    #[test]
    fn accepts_neighbors_on_shared_hosts() {
        for content in [
            "https://my-site.surge.sh/",
            "https://other.lovable.app/",
            "https://worker.someone.workers.dev/",
        ] {
            assert_eq!(judge(&event(1, content)), Verdict::Accept, "{content}");
        }
    }

    #[test]
    fn blocks_json_notes() {
        for content in [
            r#"{"header":"53dad095","threshold":"00000000","job_id":"fb5fbf7c_18253611008","coin":"quantus","_bridge_ts":1792309591.04}"#,
            r#"{"type":"presence","payload":"online"}"#,
            "  {\"v\":1,\"online\":true}\n",
            r#"{"proxies": [], "updated": 1792309452}"#,
            "[1, 2, 3]",
        ] {
            assert!(
                matches!(judge(&event(1, content)), Verdict::Reject(_)),
                "{content}"
            );
        }
    }

    #[test]
    fn accepts_jsonish_text() {
        for content in [
            "[citation needed]",
            "{not json}",
            "42",
            r#""quoted""#,
            r#"my config: {"a": 1}"#,
            "gm",
        ] {
            assert_eq!(judge(&event(1, content)), Verdict::Accept, "{content}");
        }
    }

    /// The start of a bot's note, tagged `xvd-stat`.
    const BLOB: &str = "Sj7idhF1AqWWmW4zRpu1LzDEaT8BYkJGgQhbZPoGLp2e+iu5wiTBfnPqNFDEK03mhNCl6KRB2jbRqadmgnE2ofpMapbDr3g+IE5d0p0QFBg88e5hd6f01DUu1Dvy1x8V8kySz1Dynn0F";

    #[test]
    fn blocks_base64_notes() {
        for content in [
            BLOB.to_string(),
            format!("  {BLOB}\n"),
            format!("{BLOB}=="),
            BLOB[..BASE64_MIN].to_string(),
        ] {
            assert!(
                matches!(judge(&event(1, &content)), Verdict::Reject(_)),
                "{content}"
            );
        }
        assert_eq!(judge(&event(30078, BLOB)), Verdict::Accept);
    }

    #[test]
    fn accepts_text_like_base64() {
        for content in [
            format!("my key: {BLOB}"),
            format!("{BLOB} what is this?"),
            format!("cashuA{BLOB}"),
            format!("scashA{BLOB}"),
            // URL-safe, as other tokens are.
            BLOB.replace('+', "-").replace('/', "_"),
            BLOB[..BASE64_MIN - 1].to_string(),
            "0123456789abcdef".repeat(16),
            format!("lnbc1{}", "qpzry9x8gf2tvdw0s3jn".repeat(10)),
            format!("https://example.com/{BLOB}"),
            "Ha".repeat(100),
            "あ".repeat(100),
        ] {
            assert_eq!(judge(&event(1, &content)), Verdict::Accept, "{content}");
        }
    }

    #[test]
    fn blocks_disguised_words() {
        assert_eq!(
            judge(&event(1111, "🪂 AirdrОР ᎪlЕrΤ! Claim it")),
            Verdict::Reject(
                "blocked: words disguised with lookalike letters are not allowed".into()
            )
        );
    }

    #[test]
    fn accepts_json_in_other_kinds() {
        assert_eq!(judge(&event(30078, r#"{"theme":"dark"}"#)), Verdict::Accept);
    }

    #[test]
    fn accepts_lookalikes() {
        for content in [
            "https://notaepiot.com/",
            "https://aepiot.com.example.org/",
            "https://example.com/?u=aepiot-com",
            "allgraph.romania",
        ] {
            assert_eq!(judge(&event(1, content)), Verdict::Accept, "{content}");
        }
    }
}
