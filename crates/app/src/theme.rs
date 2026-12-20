//! Visual identity. egui's defaults read as a debug tool; this gives the app
//! its own dark palette, with accents borrowed from the Super Famicom's
//! lavender case and four coloured face buttons.

use eframe::egui::{self, Color32, CornerRadius, FontId, Stroke, TextStyle, Theme};
use super_snmp_core::mib::NodeKind;

pub const BG: Color32 = Color32::from_rgb(0x16, 0x16, 0x1c);
pub const PANEL: Color32 = Color32::from_rgb(0x1d, 0x1d, 0x25);
pub const RAISED: Color32 = Color32::from_rgb(0x28, 0x28, 0x33);
pub const HOVER: Color32 = Color32::from_rgb(0x33, 0x33, 0x42);
pub const BORDER: Color32 = Color32::from_rgb(0x35, 0x35, 0x44);
pub const TEXT: Color32 = Color32::from_rgb(0xe4, 0xe4, 0xee);
pub const DIM: Color32 = Color32::from_rgb(0x8f, 0x8f, 0xa3);
pub const ACCENT: Color32 = Color32::from_rgb(0x8f, 0x82, 0xf0);
pub const ACCENT_DARK: Color32 = Color32::from_rgb(0x4a, 0x41, 0x9c);
pub const RED: Color32 = Color32::from_rgb(0xe8, 0x5d, 0x5d);
pub const YELLOW: Color32 = Color32::from_rgb(0xe9, 0xc0, 0x4c);
pub const GREEN: Color32 = Color32::from_rgb(0x4f, 0xc0, 0x7f);
pub const BLUE: Color32 = Color32::from_rgb(0x5a, 0x9c, 0xf0);

pub fn kind_color(kind: NodeKind) -> Color32 {
    match kind {
        NodeKind::Scalar => GREEN,
        NodeKind::Table => BLUE,
        NodeKind::Row | NodeKind::Column => YELLOW,
        NodeKind::Notification => RED,
        NodeKind::Node => ACCENT,
        NodeKind::Conformance | NodeKind::Implicit => BORDER,
    }
}

pub fn apply(ctx: &egui::Context) {
    ctx.set_theme(Theme::Dark);
    ctx.all_styles_mut(|style| {
        style.text_styles = [
            (TextStyle::Small, FontId::proportional(11.5)),
            (TextStyle::Body, FontId::proportional(13.5)),
            (TextStyle::Button, FontId::proportional(13.5)),
            (TextStyle::Heading, FontId::proportional(18.0)),
            (TextStyle::Monospace, FontId::monospace(12.5)),
        ]
        .into();
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.interact_size.y = 26.0;
        style.spacing.scroll.bar_width = 8.0;
        style.spacing.scroll.floating = true;

        let v = &mut style.visuals;
        v.dark_mode = true;
        v.panel_fill = PANEL;
        v.window_fill = RAISED;
        v.extreme_bg_color = BG;
        v.faint_bg_color = Color32::from_rgb(0x21, 0x21, 0x2a);
        v.window_stroke = Stroke::new(1.0, BORDER);
        v.window_corner_radius = CornerRadius::same(10);
        v.menu_corner_radius = CornerRadius::same(8);
        v.selection.bg_fill = ACCENT_DARK;
        v.selection.stroke = Stroke::new(1.0, TEXT);
        v.hyperlink_color = ACCENT;
        v.warn_fg_color = YELLOW;
        v.error_fg_color = RED;
        let radius = CornerRadius::same(6);
        v.widgets.noninteractive.bg_fill = PANEL;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT);
        v.widgets.noninteractive.corner_radius = radius;
        v.widgets.inactive.bg_fill = RAISED;
        v.widgets.inactive.weak_bg_fill = RAISED;
        v.widgets.inactive.bg_stroke = Stroke::NONE;
        v.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
        v.widgets.inactive.corner_radius = radius;
        v.widgets.hovered.bg_fill = HOVER;
        v.widgets.hovered.weak_bg_fill = HOVER;
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
        v.widgets.hovered.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        v.widgets.hovered.corner_radius = radius;
        v.widgets.active.bg_fill = ACCENT_DARK;
        v.widgets.active.weak_bg_fill = ACCENT_DARK;
        v.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
        v.widgets.active.fg_stroke = Stroke::new(1.0, Color32::WHITE);
        v.widgets.active.corner_radius = radius;
        v.widgets.open = v.widgets.hovered;
    });
}

/// A filled call-to-action button.
pub fn primary_button(text: &str) -> egui::Button<'_> {
    egui::Button::new(egui::RichText::new(text).color(Color32::WHITE).strong()).fill(ACCENT_DARK).stroke(Stroke::new(1.0, ACCENT))
}

/// A small square button drawn with strokes, for the two icons the app needs.
fn icon_button(ui: &mut egui::Ui, paint: impl FnOnce(&egui::Painter, egui::Rect, Color32)) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(26.0, 26.0), egui::Sense::click());
    if resp.hovered() {
        ui.painter().rect_filled(rect, 6, HOVER);
    }
    let color = if resp.hovered() { Color32::WHITE } else { DIM };
    paint(ui.painter(), egui::Rect::from_center_size(rect.center(), egui::vec2(14.0, 12.0)), color);
    resp
}

/// A cross, for closing a panel.
pub fn close_button(ui: &mut egui::Ui) -> egui::Response {
    icon_button(ui, |painter, r, color| {
        let r = egui::Rect::from_center_size(r.center(), egui::vec2(9.0, 9.0));
        let stroke = Stroke::new(1.5, color);
        painter.line_segment([r.left_top(), r.right_bottom()], stroke);
        painter.line_segment([r.right_top(), r.left_bottom()], stroke);
    })
}

/// A window with its left pane marked, for showing and hiding a side panel.
pub fn sidebar_button(ui: &mut egui::Ui, open: bool) -> egui::Response {
    icon_button(ui, |painter, r, color| {
        let pane = egui::Rect::from_min_max(r.min, egui::pos2(r.left() + 5.0, r.bottom()));
        if open {
            painter.rect_filled(pane, CornerRadius { nw: 2, sw: 2, ne: 0, se: 0 }, color.gamma_multiply(0.55));
        }
        painter.rect_stroke(r, 2, Stroke::new(1.3, color), egui::StrokeKind::Inside);
        painter.line_segment([pane.right_top(), pane.right_bottom()], Stroke::new(1.3, color));
    })
}

/// The shortcut modifier as this platform writes it.
pub fn shortcut(key: &str) -> String {
    if cfg!(target_os = "macos") { format!("\u{2318}{key}") } else { format!("Ctrl+{key}") }
}

pub fn dim(text: impl Into<String>) -> egui::RichText {
    egui::RichText::new(text).color(DIM)
}

pub fn section(ui: &mut egui::Ui, text: &str) {
    ui.label(egui::RichText::new(text.to_uppercase()).color(DIM).size(10.5).strong());
}
