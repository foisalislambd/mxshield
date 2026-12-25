//! Standalone CLI and HTTP/Milter daemon for the mxshield anti-spam and MIME security engine.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Parser, Subcommand, ValueEnum};
use mxshield::auth::MockDnsResolver;
use mxshield::core::{MxShieldConfig, MxShieldError, ParsedMessage, ScanContext};
use mxshield::inspect::inspect_message;
use mxshield::server::{build_app_state, serve};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "mxshield",
    version,
    about = "Modern Rust anti-spam, email authentication, and MIME/macro security engine"
)]
struct Cli {
    /// Path to TOML configuration file (else $MXSHIELD_CONFIG, else
    /// /etc/mxshield/mxshield.toml if present, else defaults; MXSHIELD_*
    /// env overrides always apply).
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run the standalone HTTP (Rspamd /checkv2 + /v1/*) and optional Milter TCP daemon.
    Serve {
        /// Override HTTP bind address (e.g. 0.0.0.0:11333).
        #[arg(short, long)]
        bind: Option<String>,
        /// Optional Milter TCP bind address (e.g. 0.0.0.0:11332).
        #[arg(short, long)]
        milter_bind: Option<String>,
    },
    /// Scan a raw RFC 5322 (.eml) file and print the spam verdict.
    Scan {
        /// Path to the raw email file.
        file: PathBuf,
        /// Optional client IP address for SPF/DNSBL/guard checks.
        #[arg(long)]
        ip: Option<IpAddr>,
        /// Optional envelope MAIL FROM address.
        #[arg(long)]
        from: Option<String>,
        /// Optional envelope RCPT TO address.
        #[arg(long)]
        rcpt: Vec<String>,
        /// Optional SMTP HELO/EHLO hostname.
        #[arg(long)]
        helo: Option<String>,
        /// Optional mailbox user scope for per-user Bayes classification.
        #[arg(long)]
        user: Option<String>,
        /// Disable live DNS lookups (use offline mock resolver).
        #[arg(long)]
        offline: bool,
        /// Output verdict as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Train the Bayesian classifier on a spam or ham .eml file.
    Learn {
        /// Class to train (spam or ham).
        class: LearnClass,
        /// Path to the raw email file.
        file: PathBuf,
        /// Optional mailbox user scope (defaults to global).
        #[arg(long)]
        user: Option<String>,
    },
    /// Run deep attachment, OOXML/OLE2 macro, PDF, and phishing URL inspection on a .eml file.
    Inspect {
        /// Path to the raw email file.
        file: PathBuf,
        /// Output inspection report as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum LearnClass {
    Spam,
    Ham,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    if let Err(err) = run().await {
        tracing::error!(error = %err, "mxshield exited with error");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), MxShieldError> {
    let cli = Cli::parse();
    let mut config = MxShieldConfig::load(cli.config.as_deref())?;
    config.validate()?;

    match cli.command {
        Commands::Serve { bind, milter_bind } => {
            if let Some(addr) = bind {
                config.server.bind = addr;
            }
            if let Some(maddr) = milter_bind {
                config.server.milter_bind = Some(maddr);
            }
            serve(config).await
        }
        Commands::Scan {
            file,
            ip,
            from,
            rcpt,
            helo,
            user,
            offline,
            json,
        } => {
            let raw = std::fs::read(&file)?;
            let dns = if offline {
                Some(Arc::new(MockDnsResolver::default()) as Arc<dyn mxshield::auth::DnsResolver>)
            } else {
                None
            };
            let state = build_app_state(config.clone(), dns)?;
            let mut ctx = ScanContext::from_raw(raw)?;
            ctx.client_ip = ip;
            ctx.envelope_from = from;
            ctx.envelope_to = rcpt;
            ctx.helo = helo;
            ctx.user = user;
            ctx.hostname = config.server.hostname;

            let verdict = state.engine.scan(&ctx).await?;
            if json {
                let out = serde_json::to_string_pretty(&verdict)
                    .map_err(|err| MxShieldError::Config(err.to_string()))?;
                println!("{out}");
            } else {
                println!(
                    "Action: {} | Score: {:.2} | Duration: {}ms",
                    verdict.action.as_str(),
                    verdict.score,
                    verdict.duration_ms
                );
                for sym in &verdict.symbols {
                    println!("  {:>6.2}  {:<28} {}", sym.score, sym.name, sym.description);
                }
            }
            Ok(())
        }
        Commands::Learn { class, file, user } => {
            let raw = std::fs::read(&file)?;
            let parsed = ParsedMessage::parse(&raw)?;
            let state = build_app_state(
                config,
                Some(Arc::new(MockDnsResolver::default()) as Arc<dyn mxshield::auth::DnsResolver>),
            )?;
            let totals = match class {
                LearnClass::Spam => state.bayes.learn_spam(&parsed, user.as_deref()).await?,
                LearnClass::Ham => state.bayes.learn_ham(&parsed, user.as_deref()).await?,
            };
            println!(
                "Learned {:?} (scope={}, spam_docs={}, ham_docs={})",
                class,
                user.as_deref().unwrap_or("global"),
                totals.spam_docs,
                totals.ham_docs
            );
            Ok(())
        }
        Commands::Inspect { file, json } => {
            let raw = std::fs::read(&file)?;
            let parsed = ParsedMessage::parse(&raw)?;
            let report = inspect_message(&parsed, &config.inspect);
            if json {
                let out = serde_json::to_string_pretty(&report)
                    .map_err(|err| MxShieldError::Config(err.to_string()))?;
                println!("{out}");
            } else {
                println!("Attachments: {}", report.attachments.len());
                for att in &report.attachments {
                    println!(
                        "  - {} ({}, {} bytes, magic={})",
                        att.filename, att.content_type, att.size_bytes, att.detected_magic
                    );
                    for sym in &att.symbols {
                        println!(
                            "      {:>6.2}  {} - {}",
                            sym.score, sym.name, sym.description
                        );
                    }
                }
                if !report.url_symbols.is_empty() {
                    println!("Suspicious URLs:");
                    for sym in &report.url_symbols {
                        println!("  {:>6.2}  {} - {}", sym.score, sym.name, sym.description);
                    }
                }
            }
            Ok(())
        }
    }
}
