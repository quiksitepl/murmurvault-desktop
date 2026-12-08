import { createApp } from "vue";
import PaletteApp from "./components/PaletteApp.vue";
import { installCrashReports } from "./lib/crash";
import "./style.css";

const app = createApp(PaletteApp);
installCrashReports(app);
app.mount("#app");
