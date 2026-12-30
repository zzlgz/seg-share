//! 界面层：事件循环在 [`app`]，主题在 [`style`]，纯逻辑与敏感文本的短期保管在 [`bridge`]，页面在 [`pages`]。

pub mod app;
pub mod bridge;
mod page_render;
pub mod pages;
pub mod style;
