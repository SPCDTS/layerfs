//! Safe linear-memory scratch buffers and binary cursor helpers for WASM calls.
use std::cell::RefCell;

thread_local! {
    static IN_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OUT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Resizes the WASM input scratch buffer to `len` bytes and returns its address.
pub fn prepare_input(len: usize) -> *mut u8 {
    IN_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        buf.resize(len, 0);
        buf.as_mut_ptr()
    })
}

/// Returns the current address of the WASM output scratch buffer.
pub fn output_ptr() -> *const u8 {
    OUT_BUF.with(|cell| cell.borrow().as_ptr())
}

/// Returns the current byte length of the WASM output scratch buffer.
pub fn output_len() -> usize {
    OUT_BUF.with(|cell| cell.borrow().len())
}

/// Runs one operation over the prepared input buffer and writes its reply into
/// the output scratch buffer, returning `0` on success or a negative error code.
pub(crate) fn run_op(f: impl FnOnce(&[u8], &mut Vec<u8>) -> Result<(), i32>) -> i32 {
    IN_BUF.with(|in_cell| {
        let input = in_cell.borrow();
        OUT_BUF.with(|out_cell| {
            let mut out = out_cell.borrow_mut();
            out.clear();
            match f(&input, &mut out) {
                Ok(()) => 0,
                Err(code) => {
                    out.clear();
                    code
                }
            }
        })
    })
}

/// Bounds-checked binary slice reader for WASM request frames.
pub(crate) struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        &self.bytes[self.at..]
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.at == self.bytes.len()
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], i32> {
        let end = self.at.checked_add(n).ok_or(-1)?;
        let slice = self.bytes.get(self.at..end).ok_or(-1)?;
        self.at = end;
        Ok(slice)
    }

    pub(crate) fn take_array<const N: usize>(&mut self) -> Result<[u8; N], i32> {
        self.take(N)?.try_into().map_err(|_| -1)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, i32> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u32_le(&mut self) -> Result<u32, i32> {
        Ok(u32::from_le_bytes(self.take_array::<4>()?))
    }

    pub(crate) fn i64_le(&mut self) -> Result<i64, i32> {
        Ok(i64::from_le_bytes(self.take_array::<8>()?))
    }

    pub(crate) fn opt_fixed<const N: usize>(&mut self) -> Result<Option<[u8; N]>, i32> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.take_array::<N>()?)),
            _ => Err(-1),
        }
    }

    pub(crate) fn str_u32(&mut self) -> Result<&'a str, i32> {
        let len = usize::try_from(self.u32_le()?).map_err(|_| -1)?;
        let raw = self.take(len)?;
        std::str::from_utf8(raw).map_err(|_| -1)
    }

    pub(crate) fn opt_str_u32(&mut self) -> Result<Option<&'a str>, i32> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.str_u32()?)),
            _ => Err(-1),
        }
    }
}
