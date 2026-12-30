//! 网络发现。系统读取与判定分开：前者只读系统快照，后者是可用固定样本测试的纯函数。

pub mod adapters;
pub mod scan;
pub(crate) mod watch;
