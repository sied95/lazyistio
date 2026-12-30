//! The data plane of ambient mode, node by node (pure): ztunnel carries the
//! traffic, and istio-cni sends it there.

use super::istiod::Level;
use std::collections::BTreeSet;

/// One of the two on a node.
#[derive(Debug, Clone, PartialEq)]
pub struct Agent {
    pub pod: String,
    pub ready: bool,
    pub restarts: i32,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct NodeAgents {
    pub node: String,
    pub ztunnel: Option<Agent>,
    pub cni: Option<Agent>,
    /// Pods whose traffic ztunnel carries, and the ones it is waiting for;
    /// or why it did not say.
    pub pods: Option<Result<(u32, u32), String>>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Nodes {
    pub nodes: Vec<NodeAgents>,
    /// Why the nodes of the cluster could not be listed: one without any of the
    /// two cannot be told then.
    pub unlisted: Option<String>,
    /// Why no istio-cni was found, when some may be out of sight.
    pub cni_unread: Option<String>,
}

/// `(level, text)`: the problems, and then the summary.
pub fn checks(all: &Nodes) -> Vec<(Level, String)> {
    let mut out = Vec::new();
    let mut fine = 0;
    for n in &all.nodes {
        let node = &n.node;
        let before = out.len();
        let agents = [&n.ztunnel, &n.cni].into_iter().flatten();
        let restarted = agents.filter(|a| a.ready && a.restarts > 0).count();
        let mut agent = |name: &str, agent: &Option<Agent>, lost: &str| match agent {
            None => out.push((
                Level::Warning,
                format!("{node}: no {name} runs here: {lost}"),
            )),
            Some(a) if !a.ready => {
                out.push((
                    Level::Bad,
                    format!("{node}: {} is not ready: {lost}", a.pod),
                ));
            }
            Some(a) if a.restarts > 0 => {
                let times = if a.restarts == 1 { "time" } else { "times" };
                let text = format!("{node}: {} restarted {} {times}", a.pod, a.restarts);
                out.push((Level::Warning, text));
            }
            Some(_) => {}
        };
        agent(
            "ztunnel",
            &n.ztunnel,
            "its pods in ambient mode have no traffic",
        );
        if n.cni.is_some() || all.cni_unread.is_none() {
            agent("istio-cni", &n.cni, "new pods do not get into ambient mode");
        }
        match &n.pods {
            Some(Ok((_, pending))) if *pending > 0 => out.push((
                Level::Warning,
                format!("{node}: ztunnel waits for {pending} pods: istio-cni has not handed them over, or istiod does not know them"),
            )),
            Some(Err(why)) => out.push((Level::Warning, format!("{node}: ztunnel does not answer: {why}"))),
            _ => {}
        }
        // A restart is worth a look, and says nothing about now.
        fine += usize::from(out.len() == before + restarted);
    }
    out.sort_by_key(|(level, _)| std::cmp::Reverse(*level));
    if let Some(why) = &all.unlisted {
        out.push((
            Level::Info,
            format!("a node without them is not told: unable to list nodes: {why}"),
        ));
    }
    let asked = all.nodes.iter().filter(|n| n.pods.is_some()).count();
    let ready = |n: &&NodeAgents| n.ztunnel.as_ref().is_some_and(|z| z.ready);
    let not_asked = (all.nodes.iter().filter(ready))
        .filter(|n| n.pods.is_none())
        .count();
    if not_asked > 0 {
        out.push((
            Level::Info,
            format!(
                "pods are counted on {asked} nodes: the other {not_asked} ztunnels were not asked"
            ),
        ));
    }
    if let Some(why) = &all.cni_unread {
        out.push((
            Level::Info,
            format!("whether istio-cni runs is not told: {why}"),
        ));
    }
    let versions: BTreeSet<&str> = (all.nodes.iter())
        .filter_map(|n| n.ztunnel.as_ref()?.version.as_deref())
        .collect();
    let carried: u32 = (all.nodes.iter())
        .filter_map(|n| Some(n.pods.as_ref()?.as_ref().ok()?.0))
        .sum();
    let versions: Vec<&str> = versions.into_iter().collect();
    if versions.len() > 1 {
        out.push((
            Level::Warning,
            format!("ztunnel has several versions: {}", versions.join(", ")),
        ));
    }
    let level = if fine == all.nodes.len() {
        Level::Ok
    } else {
        Level::Info
    };
    let version = versions.first().filter(|_| versions.len() == 1);
    let version = version.map_or(String::new(), |v| format!(" · ztunnel {v}"));
    let on = match not_asked {
        0 => String::new(),
        _ => format!(" on {asked} of them"),
    };
    out.push((
        level,
        format!(
            "{fine} of {} nodes are fine · {carried} pods in ambient mode{on}{version}",
            all.nodes.len()
        ),
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent(pod: &str, ready: bool, restarts: i32) -> Option<Agent> {
        let version = Some("1.29.4".to_string());
        Some(Agent {
            pod: pod.into(),
            ready,
            restarts,
            version,
        })
    }

    #[test]
    fn a_restart_does_not_make_a_node_bad() {
        let node = NodeAgents {
            node: "a".into(),
            ztunnel: agent("z-a", true, 1),
            cni: agent("c-a", true, 2),
            pods: Some(Ok((5, 0))),
        };
        let found = checks(&Nodes {
            nodes: vec![node],
            ..Nodes::default()
        });
        assert_eq!(found[0], (Level::Warning, "a: z-a restarted 1 time".into()));
        assert_eq!(found[2].0, Level::Ok);
    }

    #[test]
    fn the_ones_that_were_not_asked_are_told() {
        let node = |name: &str, pods| NodeAgents {
            node: name.into(),
            ztunnel: agent("z", true, 0),
            cni: agent("c", true, 0),
            pods,
        };
        let found = checks(&Nodes {
            nodes: vec![
                node("a", Some(Ok((5, 0)))),
                node("b", None),
                node("c", None),
            ],
            ..Nodes::default()
        });
        let text: Vec<&str> = found.iter().map(|(_, text)| text.as_str()).collect();
        assert_eq!(
            text,
            [
                "pods are counted on 1 nodes: the other 2 ztunnels were not asked",
                "3 of 3 nodes are fine · 5 pods in ambient mode on 1 of them · ztunnel 1.29.4"
            ]
        );
    }

    #[test]
    fn an_istio_cni_out_of_sight_is_not_missing() {
        let node = NodeAgents {
            node: "a".into(),
            ztunnel: agent("z-a", true, 0),
            cni: None,
            pods: Some(Ok((5, 0))),
        };
        let found = checks(&Nodes {
            nodes: vec![node],
            cni_unread: Some("forbidden".into()),
            ..Nodes::default()
        });
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].0, Level::Info);
        assert!(found[0].1.contains("istio-cni") && found[0].1.contains("forbidden"));
        assert_eq!(found[1].0, Level::Ok);
    }

    #[test]
    fn a_node_is_as_good_as_its_agents() {
        let good = NodeAgents {
            node: "a".into(),
            ztunnel: agent("z-a", true, 0),
            cni: agent("c-a", true, 0),
            pods: Some(Ok((5, 0))),
        };
        let mut all = Nodes {
            nodes: vec![good.clone()],
            ..Nodes::default()
        };
        let found = checks(&all);
        assert_eq!(
            found,
            [(
                Level::Ok,
                "1 of 1 nodes are fine · 5 pods in ambient mode · ztunnel 1.29.4".into()
            )]
        );
        all.nodes.push(NodeAgents {
            node: "b".into(),
            ztunnel: agent("z-b", false, 3),
            ..good.clone()
        });
        all.nodes.push(NodeAgents {
            node: "c".into(),
            cni: None,
            pods: Some(Ok((0, 2))),
            ..good
        });
        let found = checks(&all);
        assert_eq!(
            found[0],
            (
                Level::Bad,
                "b: z-b is not ready: its pods in ambient mode have no traffic".into()
            )
        );
        assert!(
            found[1].1.starts_with("c: no istio-cni") && found[2].1.contains("waits for 2 pods")
        );
        assert_eq!(found[3].0, Level::Info);
        assert!(found[3].1.starts_with("1 of 3 nodes"));
    }
}
