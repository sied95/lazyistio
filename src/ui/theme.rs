//! GitHub Dark palette. Green, yellow and red are reserved for state (healthy,
//! attention, broken). Structure uses blue, purple and the grays, so that an
//! alert never competes with decoration.

use ratatui::style::Color;

pub const BG: Color = Color::Rgb(0x0f, 0x13, 0x18);
pub const TEXT: Color = Color::Rgb(0xd1, 0xd7, 0xde);
/// Selected row in the focused panel.
pub const SELECTED: Color = Color::Rgb(0x1d, 0x35, 0x57);
/// Selected row in the other panels.
pub const SELECTED_DIM: Color = Color::Rgb(0x1c, 0x23, 0x2b);
/// Focus, headings, keys.
pub const BLUE: Color = Color::Rgb(0x79, 0xc0, 0xff);
/// Synced, healthy, allowed.
pub const GREEN: Color = Color::Rgb(0x7e, 0xe7, 0x87);
/// Errors, missing sidecar, denied.
pub const RED: Color = Color::Rgb(0xff, 0x7b, 0x72);
/// Warnings, stale.
pub const YELLOW: Color = Color::Rgb(0xe3, 0xb3, 0x41);
/// Ambient, security resources.
pub const PURPLE: Color = Color::Rgb(0xd2, 0xa8, 0xff);
/// Secondary text.
pub const GRAY: Color = Color::Rgb(0x8b, 0x94, 0x9e);
/// Inactive borders, separators.
pub const DIM: Color = Color::Rgb(0x34, 0x40, 0x4c);
