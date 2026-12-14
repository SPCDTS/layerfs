//! The `workspace` family: 10 calls, one file each (call surface 2.0;
//! `doctor`, Ephemeral-AI-Lab/layerfs#829; `resume`, SPCDTS/layerfs#3).
mod cancel;
mod changes;
mod commit;
mod doctor;
mod exec;
mod list;
mod mount;
mod resume;
mod status;
mod unmount;

use crate::dispatch::Calls;

/// Its calls, in the order help lists them.
pub(crate) fn calls() -> Calls {
    &[
        list::CALL,
        mount::CALL,
        resume::CALL,
        exec::CALL,
        cancel::CALL,
        commit::CALL,
        unmount::CALL,
        status::CALL,
        changes::CALL,
        doctor::CALL,
    ]
}
