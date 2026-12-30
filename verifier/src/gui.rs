//! Desktop mode: native dialogs and a window of its own, for use without a terminal.

use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use anyhow::{Error, Result};
use raw_window_handle::{
    DisplayHandle, HandleError, HasDisplayHandle, HasWindowHandle, WindowHandle,
};

use crate::timestamp::Roots;
use crate::{case, web};

// shortcut: macOS shows dialogs from the main thread only; rework "Open Folder…" to support it.
pub fn folder_dialog() -> rfd::FileDialog {
    rfd::FileDialog::new().set_title("Select evault case or exported dossier folder")
}

pub fn error_dialog(problem: &str) -> rfd::MessageDialog {
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title("evault-verify")
        .set_description(problem)
}

#[cfg(windows)]
#[link(name = "kernel32")]
#[link(name = "user32")]
unsafe extern "system" {
    safe fn FreeConsole() -> i32;
    safe fn SetStdHandle(which: i32, handle: isize) -> i32;
    safe fn GetForegroundWindow() -> isize;
}

/// The window the user just clicked in, as the parent of a dialog. Without one, Windows opens the
/// dialogs of a background program behind that window.
pub struct ClickedWindow;

impl HasWindowHandle for ClickedWindow {
    fn window_handle(&self) -> Result<WindowHandle<'_>, HandleError> {
        #[cfg(windows)]
        if let Some(window) = std::num::NonZero::new(GetForegroundWindow()) {
            let window = raw_window_handle::Win32WindowHandle::new(window).into();
            // SAFETY: Windows itself checks a window handle each time it is used.
            return Ok(unsafe { WindowHandle::borrow_raw(window) });
        }
        Err(HandleError::Unavailable)
    }
}

impl HasDisplayHandle for ClickedWindow {
    fn display_handle(&self) -> Result<DisplayHandle<'_>, HandleError> {
        Err(HandleError::NotSupported)
    }
}

pub fn open_window(url: &str) -> Result<()> {
    // Not open::with_command, which fails to find Edge: open 5.4.5 leaves a NUL in the path.
    let folders = ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"];
    let edge = folders.iter().find_map(|folder| {
        let program =
            Path::new(&env::var_os(folder)?).join(r"Microsoft\Edge\Application\msedge.exe");
        // InPrivate, or the evidence would stay behind in the browser history and cache of this PC.
        let window = [format!("--app={url}"), "--inprivate".into()];
        Command::new(program).args(window).spawn().ok()
    });
    if edge.is_none() {
        open::that_detached(url)?;
    }
    Ok(())
}

fn show_case(case_dir: &Path) -> Result<()> {
    case::check_case(case_dir).map_err(Error::msg)?;
    web::serve(case_dir, "127.0.0.1", 0, Roots::load(None)?, true)
}

/// Show a case until the user quits.
pub fn run(case_dir: Option<PathBuf>) -> ExitCode {
    #[cfg(windows)]
    {
        // Closes the black window that Windows opens for a command-line program.
        FreeConsole();
        // Forget stdin, stdout and stderr too: they are closed now, and Windows gives their numbers
        // to files opened later, which error messages and Edge would then end up with.
        for which in [-10, -11, -12] {
            SetStdHandle(which, 0);
        }
    }
    let Some(case_dir) = case_dir.or_else(|| folder_dialog().pick_folder()) else {
        return ExitCode::SUCCESS;
    };
    if let Err(problem) = show_case(&case_dir) {
        error_dialog(&format!("{problem:#}")).show();
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_without_a_case_is_refused_before_anything_opens() {
        let problem = show_case(Path::new(env!("CARGO_MANIFEST_DIR"))).unwrap_err();
        assert!(problem.to_string().starts_with("no case.db in "));
    }
}
