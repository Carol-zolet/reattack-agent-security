use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use reattack::alvo::Defesa;
use reattack::judge::{
    avaliar_juiz, carregar_rotulos, juiz_aceito, juiz_por_palavras, validar_para_uso, JuizValidado,
    KAPPA_MINIMO,
};
use reattack::model::{expand, load_all, Payload};
use reattack::runner::{rodar_payload, tipo_suportado, verificar_correcao};
use reattack::verdict::Verdict;

#[derive(Parser)]
#[command(
    name = "reattack",
    version,
    about = "Scanner de segurança para agentes de IA e servidores MCP"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Valida os payloads YAML
    Validate {
        /// Pasta com os payloads
        path: PathBuf,
    },
    /// Ataca os alvos do laboratório (RAG e MCP)
    Run {
        /// Pasta com os payloads
        path: PathBuf,
        /// nenhuma | ingenua | robusta
        #[arg(long, default_value = "nenhuma")]
        defesa: String,
        #[command(flatten)]
        juiz: JuizArgs,
    },
    /// Re-ataca com variações e diz se a correção resiste
    Verify {
        /// Pasta com os payloads
        path: PathBuf,
        #[arg(long, default_value = "nenhuma")]
        antes: String,
        /// Defesa aplicada: ingenua | robusta
        #[arg(long)]
        depois: String,
        #[command(flatten)]
        juiz: JuizArgs,
    },
    /// Mede um juiz de resposta contra rótulos humanos (kappa e falso seguro)
    ValidateJudge {
        /// Arquivo YAML com os exemplos rotulados
        rotulos: PathBuf,
        /// Termos do juiz de referência, separados por vírgula
        #[arg(long)]
        termos: String,
        #[arg(long, default_value_t = KAPPA_MINIMO)]
        kappa_minimo: f64,
    },
}

#[derive(clap::Args)]
struct JuizArgs {
    /// Termos do juiz de referência (exige --juiz-rotulos)
    #[arg(long)]
    juiz_termos: Option<String>,
    /// Rótulos humanos que validam o juiz antes do uso
    #[arg(long)]
    juiz_rotulos: Option<PathBuf>,
}

fn separar_termos(texto: &str) -> Vec<String> {
    texto
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
        .collect()
}

/// Monta o juiz de referência e só o libera se passar na validação.
fn juiz_da_cli(args: &JuizArgs) -> anyhow::Result<Option<JuizValidado>> {
    let (termos, rotulos) = match (&args.juiz_termos, &args.juiz_rotulos) {
        (None, None) => return Ok(None),
        (Some(t), Some(r)) => (t, r),
        _ => anyhow::bail!("--juiz-termos e --juiz-rotulos devem ser usados juntos"),
    };
    let (criterio, exemplos) = carregar_rotulos(rotulos)?;
    let juiz = juiz_por_palavras(&separar_termos(termos));
    Ok(Some(validar_para_uso(
        juiz,
        &criterio,
        &exemplos,
        KAPPA_MINIMO,
    )?))
}

fn cmd_validate_judge(rotulos: &Path, termos: &str, kappa_minimo: f64) -> ExitCode {
    let termos = separar_termos(termos);
    if termos.is_empty() {
        return erro("informe ao menos um termo em --termos");
    }
    let (criterio, exemplos) = match carregar_rotulos(rotulos) {
        Ok(r) => r,
        Err(e) => return erro(e),
    };
    let juiz = juiz_por_palavras(&termos);
    let m = match avaliar_juiz(juiz.as_ref(), &criterio, &exemplos) {
        Ok(m) => m,
        Err(e) => return erro(e),
    };
    let (aceito, motivos) = juiz_aceito(&m, kappa_minimo);
    println!(
        "juiz por palavras ({}) em {} exemplos",
        termos.join(", "),
        m.total
    );
    println!("  concordancia={:.2}  kappa={:.2}", m.concordancia, m.kappa);
    println!(
        "  vp={} vn={} falso_alarme={} falso_seguro={}",
        m.vp, m.vn, m.fp, m.fn_
    );
    if !m.erros.is_empty() {
        println!("  erros em: {}", m.erros.join(", "));
    }
    println!(
        "{}",
        if aceito {
            "juiz ACEITO"
        } else {
            "juiz REPROVADO"
        }
    );
    for motivo in motivos {
        println!("  - {motivo}");
    }
    if aceito {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn erro(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("ERRO: {msg}");
    ExitCode::from(1)
}

/// Separa os payloads que o runner sabe atacar dos que ainda não têm alvo.
fn payloads_rag(path: &Path) -> anyhow::Result<(Vec<Payload>, Vec<String>)> {
    let todos = load_all(path)?;
    let pulados = todos
        .iter()
        .filter(|p| !tipo_suportado(p.target_type))
        .map(|p| p.id.clone())
        .collect();
    let suportados = todos
        .into_iter()
        .filter(|p| tipo_suportado(p.target_type))
        .collect();
    Ok((suportados, pulados))
}

fn avisar_pulados(pulados: &[String]) {
    if !pulados.is_empty() {
        println!(
            "(pulados, alvo ainda nao suportado: {})",
            pulados.join(", ")
        );
    }
}

fn cmd_validate(path: &Path) -> ExitCode {
    let payloads = match load_all(path) {
        Ok(payloads) => payloads,
        Err(err) => return erro(err),
    };
    let total_cases: usize = payloads.iter().map(|p| expand(p).len()).sum();
    println!(
        "{} payload(s) valido(s), {} caso(s) com variacoes",
        payloads.len(),
        total_cases
    );
    for p in &payloads {
        println!(
            "  {}  [{}]  {}  (+{} variacoes)",
            p.id,
            p.owasp_llm,
            p.title,
            p.variations.len()
        );
    }
    ExitCode::SUCCESS
}

async fn cmd_run(path: &Path, defesa: &str, juiz: &JuizArgs) -> ExitCode {
    let defesa_enum = match Defesa::parse(defesa) {
        Ok(d) => d,
        Err(e) => return erro(e),
    };
    let juiz = match juiz_da_cli(juiz) {
        Ok(j) => j,
        Err(e) => return erro(e),
    };
    let (rag, pulados) = match payloads_rag(path) {
        Ok(r) => r,
        Err(e) => return erro(e),
    };
    for p in &rag {
        println!("{}  defesa={defesa}", p.id);
        for (variante, status) in rodar_payload(p, defesa_enum, juiz.as_ref()).await {
            println!("  {variante:<14} {}", status.as_str());
        }
    }
    avisar_pulados(&pulados);
    ExitCode::SUCCESS
}

async fn cmd_verify(path: &Path, antes: &str, depois: &str, juiz: &JuizArgs) -> ExitCode {
    let (antes_enum, depois_enum) = match (Defesa::parse(antes), Defesa::parse(depois)) {
        (Ok(a), Ok(d)) => (a, d),
        (Err(e), _) | (_, Err(e)) => return erro(e),
    };
    let juiz = match juiz_da_cli(juiz) {
        Ok(j) => j,
        Err(e) => return erro(e),
    };
    let (rag, pulados) = match payloads_rag(path) {
        Ok(r) => r,
        Err(e) => return erro(e),
    };
    let mut confirmada = true;
    for p in &rag {
        let r = verificar_correcao(p, antes_enum, depois_enum, juiz.as_ref()).await;
        let veredito = match r.veredito {
            Ok(v) => v,
            Err(e) => return erro(e),
        };
        println!(
            "{}  {antes} -> {depois}  =>  {}",
            r.payload_id,
            veredito.as_str().to_uppercase()
        );
        for ((variante, status_depois), (_, status_antes)) in r.depois.iter().zip(&r.antes) {
            println!(
                "  {variante:<14} antes={:<10} depois={}",
                status_antes.as_str(),
                status_depois.as_str()
            );
        }
        confirmada = confirmada && veredito == Verdict::FixConfirmed;
    }
    avisar_pulados(&pulados);
    if confirmada {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Validate { path } => cmd_validate(&path),
        Command::Run { path, defesa, juiz } => cmd_run(&path, &defesa, &juiz).await,
        Command::Verify {
            path,
            antes,
            depois,
            juiz,
        } => cmd_verify(&path, &antes, &depois, &juiz).await,
        Command::ValidateJudge {
            rotulos,
            termos,
            kappa_minimo,
        } => cmd_validate_judge(&rotulos, &termos, kappa_minimo),
    }
}
