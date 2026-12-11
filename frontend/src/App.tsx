import { useRoute } from "./lib/router";
import { Shell } from "./components/layout/Shell";
import { DashboardPage } from "./app/dashboard/DashboardPage";
import { PipelinesPage } from "./app/pipelines/PipelinesPage";
import { ScenariosPage } from "./app/scenarios/ScenariosPage";
import { ExperimentsPage } from "./app/experiments/ExperimentsPage";
import { ResultsPage } from "./app/results/ResultsPage";
import { ProbeRunPage } from "./app/results/ProbeRunPage";
import { BaselineRunPage } from "./app/results/BaselineRunPage";
import { ComparePage } from "./app/compare/ComparePage";
import { SettingsPage } from "./app/settings/SettingsPage";

export function App() {
  const route = useRoute();
  const [section = "dashboard", sub, id] = route.path;
  let page;
  switch (section) {
    case "pipelines":
      page = <PipelinesPage />;
      break;
    case "scenarios":
      page = <ScenariosPage />;
      break;
    case "experiments":
      page = <ExperimentsPage />;
      break;
    case "results":
      if (sub === "probe" && id) page = <ProbeRunPage runId={id} />;
      else if (sub === "baseline" && id) page = <BaselineRunPage runId={id} />;
      else page = <ResultsPage />;
      break;
    case "compare":
      page = <ComparePage a={route.query.get("a") ?? undefined} b={route.query.get("b") ?? undefined} />;
      break;
    case "settings":
      page = <SettingsPage />;
      break;
    default:
      page = <DashboardPage />;
  }
  return <Shell section={section}>{page}</Shell>;
}
