export type PanelComponent = () => React.JSX.Element;

import { Overview } from "./panels/overview";
import { NodePanel } from "./panels/node";
import { ContactsPanel } from "./panels/contacts";
import { MenuPanel } from "./panels/menu";
import { CardsPanel } from "./panels/cards";
import { ChannelsPanel } from "./panels/channels";
import { ArticlesPanel } from "./panels/articles";
import { BillingPanel } from "./panels/billing";
import { VouchersPanel } from "./panels/vouchers";
import { CatalogPanel } from "./panels/catalog";
import { ConnectorsPanel } from "./panels/connectors";
import { AiPanel } from "./panels/ai";
import { AlertsPanel } from "./panels/alerts";
import { SsoPanel } from "./panels/sso";
import { PollsPanel } from "./panels/polls";
import { Web3Panel } from "./panels/web3";
import { WorkflowsPanel } from "./panels/workflows";
import { RuntimePanel } from "./panels/runtime";
import { OutboxPanel } from "./panels/outbox";
import { CallbacksPanel } from "./panels/callbacks";
import { TokensPanel } from "./panels/tokens";
import { SettingsPanel } from "./panels/settings";
import { RuntimeConfigPanel } from "./panels/runtimeConfig";
import { DiagnosticsPanel } from "./panels/diagnostics";
import { PapPanel } from "./panels/pap";
import { StorePanel } from "./panels/storeNode";
import { SuitePanel } from "./panels/suite";
import { BusinessPanel } from "./panels/business";
import { ChatAutoPanel } from "./panels/chatAuto";

export const VIEWS: Record<string, PanelComponent> = {
  overview: Overview,
  node: NodePanel,
  contacts: ContactsPanel,
  menu: MenuPanel,
  cards: CardsPanel,
  channels: ChannelsPanel,
  articles: ArticlesPanel,
  billing: BillingPanel,
  vouchers: VouchersPanel,
  catalog: CatalogPanel,
  connectors: ConnectorsPanel,
  ai: AiPanel,
  alerts: AlertsPanel,
  sso: SsoPanel,
  polls: PollsPanel,
  web3: Web3Panel,
  workflows: WorkflowsPanel,
  runtime: RuntimePanel,
  outbox: OutboxPanel,
  callbacks: CallbacksPanel,
  tokens: TokensPanel,
  settings: SettingsPanel,
  runtimeConfig: RuntimeConfigPanel,
  diagnostics: DiagnosticsPanel,
  pap: PapPanel,
  store: StorePanel,
  suite: SuitePanel,
  business: BusinessPanel,
  chatAuto: ChatAutoPanel,
};
