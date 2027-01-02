plugin_toolkit::instrument::bootstrap!();
use plugin_toolkit::plugin::PluginServer;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    PluginServer::named("smb", plugin_toolkit::plugin_version!())
        .storage(smb::SmbBackend::new("smb"))
        .backend(
            smb::backup_target::backend_def(),
            Box::new(smb::backup_target::dispatcher),
        )
        .serve()
}
