//! `bmk-desktop`: the kit's window. See src/lib.rs.

#![forbid(unsafe_code)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    bmk_desktop::run();
}
